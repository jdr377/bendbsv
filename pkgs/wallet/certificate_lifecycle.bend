import Base
import ../protocols/certificates_real.bend as Cert
import ../protocols/common.bend as Common
import ../crypto/brc43_contract.bend as Brc43
import ../crypto/der.bend as Der
import ../crypto/hmac.bend as Hmac
import ../crypto/scalar256.bend as Scalar

# BRC-52 certificate lifecycle. Host adapters supply authenticated identities,
# approval, chain context, entropy, and compare-and-swap storage.
type LifecycleError is Data:
  CertificateError{error: Cert.RevealError}
  IdentityMismatch{}
  IssuanceMismatch{}
  InvalidChallenge{}
  NotAuthorized{}
  Revoked{}
  UnknownRevocation{}
  DisabledRevocationPolicyRequired{}
  UntrustedCertifier{}

type PendingIssuance is Data:
  PendingIssuance{type_id: +List<U32>, subject: +List<U32>, issuer: +List<U32>, client_nonce: +List<U32>, master: Cert.MasterFields}

type StoredCertificate is Data:
  StoredCertificate{signed_core: +List<U32>, envelope: +List<U32>, revealer: +List<U32>}

type DisclosureGrant is Data:
  DisclosureGrant{origin: +List<U32>, signed_core: +List<U32>, verifier: +List<U32>, fields: +List<+List<U32>>}

def check(ok: Bool, error: LifecycleError) -> Result<&2, &2, LifecycleError, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{error}

def cert_result(-a: Data, result: Result<&2, &2, Cert.RevealError, a>) -> Result<&2, &2, LifecycleError, a>:
  match result:
    case Done{value}: Done{value}
    case Fail{error}: Fail{CertificateError{error}}

def trusted(status: Cert.TrustStatus) -> Result<&2, &2, LifecycleError, Unit>:
  match status:
    case Cert.Trusted{}: Done{Unit{}}
    case Cert.Revoked{}: Fail{Revoked{}}
    case Cert.UnknownRevocation{}: Fail{UnknownRevocation{}}
    case Cert.DisabledRevocationPolicyRequired{}: Fail{DisabledRevocationPolicyRequired{}}
    case Cert.Untrusted{}: Fail{UntrustedCertifier{}}

def private_party(anyone: Result<&2, &2, Cert.RevealError, +List<U32>>, party: +List<U32>) -> Bool:
  match anyone:
    case Done{public_key}: Bool.not(Cert.bytes_eq(public_key, party))
    case Fail{_}: False{}

def accept_direct.parsed(+cert: Cert.Certificate, wire: +List<U32>, +master: +List<Cert.KeyringEntry>, +revealer: +List<U32>, subject_priv: +List<U32>, policy: Cert.TrustPolicy) -> Result<&2, &2, LifecycleError, StoredCertificate>:
  do Result<&2, &2, LifecycleError, StoredCertificate>:
    _ : Unit <- cert_result(Unit, Cert.validate_direct_acquisition(cert, master, revealer, subject_priv))
    _ : Unit <- trusted(Cert.trust_status(cert, policy))
    envelope : +List<U32> <- cert_result(+List<U32>, Cert.encode_certificate_with_keyring(Cert.CertificateWithKeyring{cert, master}))
    return StoredCertificate{wire, envelope, revealer}

def accept_direct(+wire: +List<U32>, master: +List<Cert.KeyringEntry>, +revealer: +List<U32>, authenticated_revealer: +List<U32>, subject_priv: +List<U32>, policy: Cert.TrustPolicy) -> Result<&2, &2, LifecycleError, StoredCertificate>:
  do Result<&2, &2, LifecycleError, StoredCertificate>:
    _ : Unit <- check(Cert.bytes_eq(revealer, authenticated_revealer) && private_party(Cert.anyone_pub_sec(), revealer), IdentityMismatch{})
    parsed : Cert.Certificate <- cert_result(Cert.Certificate, Cert.parse_certificate_binary(wire))
    stored : StoredCertificate <- accept_direct.parsed(parsed, wire, master, revealer, subject_priv, policy)
    return stored

# The Toolbox nonce key ID uses WHATWG TextDecoder over the raw 16-byte salt.
# An invalid continuation emits a replacement and lets that byte start anew.
def nonce_text.go(fuel: Nat, state: Common.Utf8St, +bytes: +List<U32>, retry: +List<U32>) -> +List<U32>:
  match fuel:
    case 0n: Nil{}
    case 1n+remaining:
      match state bytes:
        case Common.Utf8Lead{} Nil{}: Nil{}
        case Common.Utf8Done{cp} _:
          cp <> nonce_text.go(remaining, Common.Utf8Lead{}, bytes, Nil{})
        case Common.Utf8Bad{_} _:
          65533 <> nonce_text.go(remaining, Common.Utf8Lead{}, retry, Nil{})
        case Common.Utf8Lead{} +b <> +tail:
          nonce_text.go(remaining, Common.utf8_state_ascii(b, Common.is_ascii(b)), tail, tail)
        case Common.Utf8K2{bits} +b <> tail:
          nonce_text.go(remaining, Common.utf8_kcont(bits, b, Common.cont_lo(b, 128)), tail, bytes)
        case Common.Utf8K3a{bits, lo, hi} +b <> tail:
          nonce_text.go(remaining, Common.utf8_k3a(bits, b, Common.in_u32(b, lo, hi)), tail, bytes)
        case Common.Utf8K3b{bits} +b <> tail:
          nonce_text.go(remaining, Common.utf8_kcont(bits, b, Common.cont_lo(b, 128)), tail, bytes)
        case Common.Utf8K4a{bits, lo, hi} +b <> tail:
          nonce_text.go(remaining, Common.utf8_k4a(bits, b, Common.in_u32(b, lo, hi)), tail, bytes)
        case Common.Utf8K4b{bits} +b <> tail:
          nonce_text.go(remaining, Common.utf8_k4b(bits, b, Common.cont_lo(b, 128)), tail, bytes)
        case Common.Utf8K4c{bits} +b <> tail:
          nonce_text.go(remaining, Common.utf8_kcont(bits, b, Common.cont_lo(b, 128)), tail, bytes)
        case _ Nil{}: [65533]

def nonce_text.strip_bom(chars: +List<U32>) -> +List<U32>:
  match chars:
    case +cp <> +tail: Bool.pick(+List<U32>, U32.is_eq(cp, 65279), tail, cp <> tail)
    case Nil{}: Nil{}

def nonce_key_id.encoded(result: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> +List<U32>:
  match result:
    case Done{value}: value
    case Fail{_}: Nil{}

def nonce_key_id(salt: +List<U32>) -> +List<U32>:
  nonce_key_id.encoded(Common.utf8_encode(nonce_text.strip_bom(nonce_text.go(64n, Common.Utf8Lead{}, salt, Nil{}))))

def issuance_hmac(+priv: +List<U32>, +peer: +List<U32>, invoice: +List<U32>, data: +List<U32>) -> Result<&2, &2, LifecycleError, +List<U32>>:
  do Result<&2, &2, LifecycleError, +List<U32>>:
    key : +List<U32> <- cert_result(+List<U32>, Cert.field_sym_key(priv, peer, invoice))
    return Hmac.hmac_sha256(Der.strip_leading_zeros(key), data)

def make_issuance_nonce(+salt: +List<U32>, +priv: +List<U32>, peer: +List<U32>) -> Result<&2, &2, LifecycleError, +List<U32>>:
  do Result<&2, &2, LifecycleError, +List<U32>>:
    _ : Unit <- check(Cert.exactly_bytes(16n, salt), InvalidChallenge{})
    tag : +List<U32> <- issuance_hmac(priv, peer, List.append(&2, U32, Cert.codepoints("2-server hmac-"), nonce_key_id(salt)), salt)
    return List.append(&2, U32, salt, tag)

def same_token.go(a: +List<U32>, b: +List<U32>, difference: U32) -> Bool:
  match a b:
    case Nil{} Nil{}: U32.is_eq(difference, 0)
    case x <> xs y <> ys: same_token.go(xs, ys, U32.or(difference, U32.xor(x, y)))
    case _ _: False{}

def check_issuance_nonce(+wire: +List<U32>, priv: +List<U32>, peer: +List<U32>) -> Result<&2, &2, LifecycleError, Unit>:
  do Result<&2, &2, LifecycleError, Unit>:
    _ : Unit <- check(Cert.exactly_bytes(48n, wire), InvalidChallenge{})
    want : +List<U32> <- make_issuance_nonce(Cert.take_n(16n, wire), priv, peer)
    result : Unit <- check(same_token.go(wire, want, 0), InvalidChallenge{})
    return result

# Current Toolbox /signCertificate profile. The key ID is the encoded server
# token followed by the encoded client token. The MAC data has client first.
def issuance_serial(priv: +List<U32>, peer: +List<U32>, +client_nonce: +List<U32>, +server_nonce: +List<U32>) -> Result<&2, &2, LifecycleError, +List<U32>>:
  +invoice = Cert.codepoints("2-certificate issuance-" ++ Common.b64_encode(server_nonce) ++ Common.b64_encode(client_nonce))
  issuance_hmac(priv, peer, invoice, List.append(&2, U32, client_nonce, server_nonce))

def local_subject.derived(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, LifecycleError, +List<U32>>:
  match r:
    case Done{sec}: Done{sec}
    case Fail{_}: Fail{IdentityMismatch{}}

def local_subject(key: Maybe<&1, Scalar.Scalar256>) -> Result<&2, &2, LifecycleError, +List<U32>>:
  local_subject.derived(Brc43.pub_from_scalars(key))

def begin_issuance(+type_id: +List<U32>, +issuer: +List<U32>, salt: +List<U32>, fields: +List<Cert.PlainField>, +subject_priv: +List<U32>) -> Result<&2, &2, LifecycleError, PendingIssuance>:
  do Result<&2, &2, LifecycleError, PendingIssuance>:
    _ : Unit <- check(Cert.exactly_bytes(32n, type_id) && Cert.valid_sec(issuer) && private_party(Cert.anyone_pub_sec(), issuer), IssuanceMismatch{})
    subject : +List<U32> <- local_subject(Scalar.secret_from_bytes(subject_priv))
    nonce : +List<U32> <- make_issuance_nonce(salt, subject_priv, issuer)
    master : Cert.MasterFields <- cert_result(Cert.MasterFields, Cert.encrypt_certificate_fields(fields, subject_priv, issuer))
    return PendingIssuance{type_id, subject, issuer, nonce, master}

def field_value_matches(r: Result<&2, &2, Cert.RevealError, +List<U32>>, value: +List<U32>) -> Bool:
  match r:
    case Done{found}: Cert.bytes_eq(value, found)
    case Fail{_}: False{}

def encrypted_fields_match(want: +List<Cert.CertField>, +got: +List<Cert.CertField>) -> Bool:
  match want:
    case Nil{}: True{}
    case Cert.CertField{name, value} <> rest:
      field_value_matches(Cert.find_field(got, name), value) && encrypted_fields_match(rest, got)

def issued_fields_match(+want: +List<Cert.CertField>, +got: +List<Cert.CertField>) -> Bool:
  Nat.is_eq(List.length(&2, Cert.CertField, want), List.length(&2, Cert.CertField, got)) && encrypted_fields_match(want, got)

def complete_issuance.parsed(+cert: Cert.Certificate, pending: PendingIssuance, wire: +List<U32>, authenticated_issuer: +List<U32>, +server_nonce: +List<U32>, +subject_priv: +List<U32>, policy: Cert.TrustPolicy) -> Result<&2, &2, LifecycleError, StoredCertificate>:
  match cert pending:
    case Cert.Certificate{actual_type, serial, actual_subject, actual_issuer, _, _, actual_fields, _} PendingIssuance{type_id, subject, +issuer, +client_nonce, Cert.MasterFields{fields, entries}}:
      do Result<&2, &2, LifecycleError, StoredCertificate>:
        _ : Unit <- check(Cert.bytes_eq(issuer, authenticated_issuer) && Cert.bytes_eq(issuer, actual_issuer) && Cert.bytes_eq(subject, actual_subject) && private_party(Cert.anyone_pub_sec(), issuer), IdentityMismatch{})
        _ : Unit <- check(Cert.bytes_eq(type_id, actual_type) && issued_fields_match(fields, actual_fields), IssuanceMismatch{})
        _ : Unit <- check(Bool.not(same_token.go(client_nonce, server_nonce, 0)), InvalidChallenge{})
        _ : Unit <- check_issuance_nonce(client_nonce, subject_priv, issuer)
        _ : Unit <- check_issuance_nonce(server_nonce, subject_priv, issuer)
        expected_serial : +List<U32> <- issuance_serial(subject_priv, issuer, client_nonce, server_nonce)
        _ : Unit <- check(same_token.go(serial, expected_serial, 0), IssuanceMismatch{})
        saved : StoredCertificate <- accept_direct.parsed(cert, wire, entries, issuer, subject_priv, policy)
        return saved

def complete_issuance(+pending: PendingIssuance, +wire: +List<U32>, authenticated_issuer: +List<U32>, server_nonce: +List<U32>, subject_priv: +List<U32>, policy: Cert.TrustPolicy) -> Result<&2, &2, LifecycleError, StoredCertificate>:
  do Result<&2, &2, LifecycleError, StoredCertificate>:
    cert : Cert.Certificate <- cert_result(Cert.Certificate, Cert.parse_certificate_binary(wire))
    saved : StoredCertificate <- complete_issuance.parsed(cert, pending, wire, authenticated_issuer, server_nonce, subject_priv, policy)
    return saved

def reveals_granted(requests: +List<Cert.RevealRequest>, +fields: +List<+List<U32>>) -> Bool:
  match requests:
    case Nil{}: True{}
    case Cert.RevealRequest{name, _} <> rest:
      Cert.contains(fields, name) && reveals_granted(rest, fields)

def check_grant(grant: DisclosureGrant, origin: +List<U32>, signed_core: +List<U32>, verifier: +List<U32>, requests: +List<Cert.RevealRequest>) -> Bool:
  match grant:
    case DisclosureGrant{allowed_origin, allowed_core, allowed_verifier, fields}:
      Cert.bytes_eq(allowed_origin, origin) && Cert.bytes_eq(allowed_core, signed_core) && Cert.bytes_eq(allowed_verifier, verifier) && reveals_granted(requests, fields)

def disclose.parsed(parsed: Cert.CertificateWithKeyring, wire: +List<U32>, revealer: +List<U32>, verifier: +List<U32>, requests: +List<Cert.RevealRequest>, priv: +List<U32>, policy: Cert.TrustPolicy) -> Result<&2, &2, LifecycleError, +List<Cert.KeyringEntry>>:
  match parsed:
    case Cert.CertificateWithKeyring{+cert, master}:
      do Result<&2, &2, LifecycleError, +List<Cert.KeyringEntry>>:
        core : +List<U32> <- cert_result(+List<U32>, Cert.serialize_certificate_binary(cert))
        _ : Unit <- check(Cert.bytes_eq(core, wire), IssuanceMismatch{})
        _ : Unit <- trusted(Cert.trust_status(cert, policy))
        out : +List<Cert.KeyringEntry> <- cert_result(+List<Cert.KeyringEntry>, Cert.create_keyring_from_revealer(cert, master, requests, priv, revealer, verifier))
        return out

def disclose(stored: StoredCertificate, grant: DisclosureGrant, origin: +List<U32>, +verifier: +List<U32>, +requests: +List<Cert.RevealRequest>, priv: +List<U32>, policy: Cert.TrustPolicy) -> Result<&2, &2, LifecycleError, +List<Cert.KeyringEntry>>:
  match stored:
    case StoredCertificate{+core, envelope, revealer}:
      do Result<&2, &2, LifecycleError, +List<Cert.KeyringEntry>>:
        _ : Unit <- check(check_grant(grant, origin, core, verifier, requests) && private_party(Cert.anyone_pub_sec(), verifier), NotAuthorized{})
        parsed : Cert.CertificateWithKeyring <- cert_result(Cert.CertificateWithKeyring, Cert.decode_certificate_with_keyring(envelope))
        out : +List<Cert.KeyringEntry> <- disclose.parsed(parsed, core, revealer, verifier, requests, priv, policy)
        return out
