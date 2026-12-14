import Base
import ../../pkgs/primitives/cursor.bend as Cursor
import ../../pkgs/protocols/certificates_real.bend as Cert
import ../../pkgs/wallet/certificate_lifecycle.bend as Life

def append(a: +List<U32>, b: +List<U32>) -> +List<U32>:
  List.append(&2, U32, a, b)

def framed(+bytes: +List<U32>) -> +List<U32>:
  append(Cert.varint_u32(U32.from_nat(List.length(&2, U32, bytes))), bytes)

def vout_le(+v: U32) -> +List<U32>:
  [U32.and(v, 255), U32.and(U32.shrn(v, 8n), 255), U32.and(U32.shrn(v, 16n), 255), U32.and(U32.shrn(v, 24n), 255)]

def read_vout(a: U32, b: U32, c: U32, d: U32) -> U32:
  U32.or(a, U32.or(U32.shln(b, 8n), U32.or(U32.shln(c, 16n), U32.shln(d, 24n))))

def code(e: Life.LifecycleError) -> U32:
  match e:
    case Life.CertificateError{Cert.ResourceLimit{}}: 17
    case Life.CertificateError{Cert.MissingDependency{}}: 16
    case Life.CertificateError{Cert.DecryptionFailed{}}: 25
    case Life.CertificateError{_}: 29
    case Life.IdentityMismatch{}: 25
    case Life.IssuanceMismatch{}: 25
    case Life.InvalidChallenge{}: 25
    case Life.NotAuthorized{}: 37
    case Life.Revoked{}: 25
    case Life.UnknownRevocation{}: 16
    case Life.DisabledRevocationPolicyRequired{}: 16
    case Life.UntrustedCertifier{}: 10

def bytes_result(result: Result<&2, &2, Life.LifecycleError, +List<U32>>) -> +List<U32>:
  match result:
    case Done{bytes}: 0 <> bytes
    case Fail{e}: [code(e)]

def table.exact(result: Result<&2, &2, Cert.RevealError, Cert.WireFields>) -> Result<&2, &2, Life.LifecycleError, +List<Cert.CertField>>:
  match result:
    case Done{Cert.WireFields{fields, Cursor.Cursor{Nil{}}}}: Done{fields}
    case Done{_}: Fail{Life.CertificateError{Cert.InvalidCertificate{}}}
    case Fail{error}: Fail{Life.CertificateError{error}}

def table(bytes: +List<U32>) -> Result<&2, &2, Life.LifecycleError, +List<Cert.CertField>>:
  table.exact(Cert.read_field_table(Cursor.Cursor{bytes}))

def plain_fields(rows: +List<Cert.CertField>) -> +List<Cert.PlainField>:
  match rows:
    case Nil{}: Nil{}
    case Cert.CertField{name, +material} <> rest:
      +key = Cert.take_n(32n, material)
      +field_iv = Cert.take_n(32n, Cert.drop_n(32n, material))
      +wrap_iv = Cert.take_n(32n, Cert.drop_n(64n, material))
      Cert.PlainField{name, Cert.drop_n(96n, material), key, field_iv, wrap_iv} <> plain_fields(rest)

def reveal_fields(rows: +List<Cert.CertField>) -> +List<Cert.RevealRequest>:
  match rows:
    case Nil{}: Nil{}
    case Cert.CertField{name, iv} <> rest: Cert.RevealRequest{name, iv} <> reveal_fields(rest)

def field_names(rows: +List<Cert.CertField>) -> +List<+List<U32>>:
  match rows:
    case Nil{}: Nil{}
    case Cert.CertField{name, _} <> rest: name <> field_names(rest)

def keyring.table(entries: +List<Cert.KeyringEntry>) -> Result<&2, &2, Life.LifecycleError, +List<U32>>:
  do Result<&2, &2, Life.LifecycleError, +List<U32>>:
    wrapped : +List<Cert.CertField> <- Life.cert_result(+List<Cert.CertField>, Cert.encode_keyring(entries, Nil{}))
    return Cert.fields_frame(wrapped)

def read_keyring(bytes: +List<U32>) -> Result<&2, &2, Life.LifecycleError, +List<Cert.KeyringEntry>>:
  do Result<&2, &2, Life.LifecycleError, +List<Cert.KeyringEntry>>:
    rows : +List<Cert.CertField> <- table(bytes)
    entries : +List<Cert.KeyringEntry> <- Life.cert_result(+List<Cert.KeyringEntry>, Cert.decode_keyring(rows, Nil{}))
    return entries

def observation_state(tag: U32) -> Cert.RevocationOutpointState:
  match tag:
    case 1: Cert.OutpointUnspent{}
    case 2: Cert.OutpointSpent{}
    case _: Cert.OutpointUnknown{}

def evidence(bytes: +List<U32>, type_allowance: +List<U32>) -> Cert.RevocationView:
  match bytes:
    case tag <> a <> b <> c <> d <> txid:
      Cert.RevocationView{[Cert.RevocationObservation{txid, read_vout(a, b, c, d), observation_state(tag)}], [type_allowance]}
    case _:
      Cert.RevocationView{Nil{}, [type_allowance]}

def trust(issuer: +List<U32>, revocation: +List<U32>, type_allowance: +List<U32>) -> Cert.TrustPolicy:
  Cert.OutpointTrustPolicy{[issuer], evidence(revocation, type_allowance)}

def inspect.result(parsed: Result<&2, &2, Cert.RevealError, Cert.Certificate>) -> +List<U32>:
  match parsed:
    case Fail{e}: [code(Life.CertificateError{e})]
    case Done{Cert.Certificate{typ, serial, subject, issuer, txid, vout, fields, signature}}:
      0 <> append(typ, append(serial, append(subject, append(issuer, append(txid, append(vout_le(vout), append(Cert.fields_frame(fields), signature)))))))

def stored_bytes(stored: Life.StoredCertificate) -> +List<U32>:
  match stored:
    case Life.StoredCertificate{_, envelope, _}: envelope

def acquire_direct(+core: +List<U32>, master: +List<U32>, revealer: +List<U32>, authenticated: +List<U32>, priv: +List<U32>, policy: Cert.TrustPolicy) -> Result<&2, &2, Life.LifecycleError, +List<U32>>:
  do Result<&2, &2, Life.LifecycleError, +List<U32>>:
    entries : +List<Cert.KeyringEntry> <- read_keyring(master)
    saved : Life.StoredCertificate <- Life.accept_direct(core, entries, revealer, authenticated, priv, policy)
    return stored_bytes(saved)

def prepare_bytes(pending: Life.PendingIssuance) -> Result<&2, &2, Life.LifecycleError, +List<U32>>:
  match pending:
    case Life.PendingIssuance{type_id, subject, issuer, client, Cert.MasterFields{fields, entries}}:
      do Result<&2, &2, Life.LifecycleError, +List<U32>>:
        wraps : +List<U32> <- keyring.table(entries)
        return append(type_id, append(subject, append(issuer, append(client, append(framed(Cert.fields_frame(fields)), wraps)))))

def prepare(type_id: +List<U32>, issuer: +List<U32>, salt: +List<U32>, plain: +List<U32>, priv: +List<U32>) -> Result<&2, &2, Life.LifecycleError, +List<U32>>:
  do Result<&2, &2, Life.LifecycleError, +List<U32>>:
    rows : +List<Cert.CertField> <- table(plain)
    pending : Life.PendingIssuance <- Life.begin_issuance(type_id, issuer, salt, plain_fields(rows), priv)
    out : +List<U32> <- prepare_bytes(pending)
    return out

def split_fields(result: Result<&2, &2, Cert.RevealError, Cursor.CursorExact>, type_id: +List<U32>, subject: +List<U32>, issuer: +List<U32>, client: +List<U32>) -> Result<&2, &2, Life.LifecycleError, Life.PendingIssuance>:
  match result:
    case Fail{e}: Fail{Life.CertificateError{e}}
    case Done{Cursor.CursorExact{field_wire, Cursor.Cursor{master_wire}}}:
      do Result<&2, &2, Life.LifecycleError, Life.PendingIssuance>:
        fields : +List<Cert.CertField> <- table(field_wire)
        entries : +List<Cert.KeyringEntry> <- read_keyring(master_wire)
        return Life.PendingIssuance{type_id, subject, issuer, client, Cert.MasterFields{fields, entries}}

def read_pending(+wire: +List<U32>) -> Result<&2, &2, Life.LifecycleError, Life.PendingIssuance>:
  +type_id = Cert.take_n(32n, wire)
  +subject = Cert.take_n(33n, Cert.drop_n(32n, wire))
  +issuer = Cert.take_n(33n, Cert.drop_n(65n, wire))
  +client = Cert.take_n(48n, Cert.drop_n(98n, wire))
  split_fields(Cert.read_length_prefixed(64512, Cursor.Cursor{Cert.drop_n(146n, wire)}, Cert.ResourceLimit{}), type_id, subject, issuer, client)

def acquire_issued(core: +List<U32>, pending_wire: +List<U32>, authenticated: +List<U32>, server_nonce: +List<U32>, priv: +List<U32>, policy: Cert.TrustPolicy) -> Result<&2, &2, Life.LifecycleError, +List<U32>>:
  do Result<&2, &2, Life.LifecycleError, +List<U32>>:
    pending : Life.PendingIssuance <- read_pending(pending_wire)
    saved : Life.StoredCertificate <- Life.complete_issuance(pending, core, authenticated, server_nonce, priv, policy)
    return stored_bytes(saved)

def prove(stored: Life.StoredCertificate, +verifier: +List<U32>, origin: +List<U32>, allowed_origin: +List<U32>, allowed_core: +List<U32>, allowed_verifier: +List<U32>, requests: +List<U32>, allowed: +List<U32>, priv: +List<U32>, policy: Cert.TrustPolicy) -> Result<&2, &2, Life.LifecycleError, +List<U32>>:
  do Result<&2, &2, Life.LifecycleError, +List<U32>>:
    picks : +List<Cert.CertField> <- table(requests)
    fields : +List<Cert.CertField> <- table(allowed)
    out : +List<Cert.KeyringEntry> <- Life.disclose(stored, Life.DisclosureGrant{allowed_origin, allowed_core, allowed_verifier, field_names(fields)}, origin, verifier, reveal_fields(picks), priv, policy)
    result : +List<U32> <- keyring.table(out)
    return result

def serialize(type_id: +List<U32>, serial: +List<U32>, subject: +List<U32>, issuer: +List<U32>, outpoint: +List<U32>, fields: +List<U32>, signature: +List<U32>) -> Result<&2, &2, Life.LifecycleError, +List<U32>>:
  match outpoint:
    case a <> b <> c <> d <> txid:
      do Result<&2, &2, Life.LifecycleError, +List<U32>>:
        entries : +List<Cert.CertField> <- table(fields)
        cert : +List<U32> <- Life.cert_result(+List<U32>, Cert.serialize_certificate_binary(Cert.Certificate{type_id, serial, subject, issuer, txid, read_vout(a, b, c, d), entries, signature}))
        return cert
    case _:
      Fail{Life.IssuanceMismatch{}}

def call(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [[0], core]: inspect.result(Cert.parse_certificate_binary(core))
    case [[1], core, master, revealer, authenticated, priv, issuer, observation, allow_type]:
      bytes_result(acquire_direct(core, master, revealer, authenticated, priv, trust(issuer, observation, allow_type)))
    case [[2], type_id, issuer, salt, plaintext, priv]:
      bytes_result(prepare(type_id, issuer, salt, plaintext, priv))
    case [[3], core, pending, authenticated, server_nonce, priv, issuer, observation, allow_type]:
      bytes_result(acquire_issued(core, pending, authenticated, server_nonce, priv, trust(issuer, observation, allow_type)))
    case [[4], core, envelope, revealer, verifier, origin, allowed_origin, allowed_core, allowed_verifier, requests, allowed, priv, issuer, observation, allow_type]:
      bytes_result(prove(Life.StoredCertificate{core, envelope, revealer}, verifier, origin, allowed_origin, allowed_core, allowed_verifier, requests, allowed, priv, trust(issuer, observation, allow_type)))
    case [[5], type_id, serial, subject, issuer, outpoint, fields, signature]:
      bytes_result(serialize(type_id, serial, subject, issuer, outpoint, fields, signature))
    case _:
      [1]
