import Base
import ./common.bend as Common
import ../primitives/u64.bend as U64
import ../primitives/hash.bend as Hash
import ./certificates_real.bend as CertsReal

# ==============================================================================
# Identity discovery, selection and certificate request contracts
# (bsv-plan-cat-identity-app)
# References (local BRC text wins over TS behavior):
#   ReferenceRepos/BRCs/wallet/0189.md   BRC-189 (Identity Discovery and
#                                         Personal Trust)
#   ReferenceRepos/BRCs/wallet/0100.md   BRC-100 (Wallet Interface; the two
#                                         discovery methods and codes 21/22)
#   ReferenceRepos/BRCs/peer-to-peer/0052.md  BRC-52 (Identity Certificates)
#   ReferenceRepos/ts-stack/packages/sdk/src/wallet/Wallet.interfaces.ts
#   ReferenceRepos/ts-stack/packages/sdk/src/wallet/validationHelpers.ts
#   ReferenceRepos/ts-stack/packages/sdk/src/identity/
#
# WHAT THIS MODULE IS
#   The named, typed boundary for three record families and one decision:
#
#     1. DISCOVERY RECORDS (BRC-189 §10 / BRC-100 codes 21/22)
#        discoverByIdentityKey{identityKey, limit?, offset?, seekPermission?}
#        discoverByAttributes{attributes (1..32 entries, names 1..50 UTF-8
#          bytes, values 1..500 UTF-8 bytes), limit?, offset?,
#          seekPermission?}
#        limit 1..10000 when present; offset any U32 (the JSON wire bound is
#        the host's); defaults (10, 0, true) are NEVER applied here.
#
#     2. A SELECTED KEY (BRC-189 §10/§11.3)
#        KeySelection{identity_key} — the key the application selected from a
#        discovery result or already holds. It carries NO assertion content.
#
#     3. A VALID ASSERTION (BRC-189 §5.2/§16)
#        AssertionEvidence{subject, certifier, cert_type (32 bytes),
#          serial_number (32 bytes), revocation} — a supplied assertion from
#        an issuer. The assertion's cryptographic validity is a backend fact
#        the host supplies; this module records it with the revocation status
#        made EXPLICIT. All-zero revocation outpoints (vout 0) mean
#        "revocation disabled", never "revocation checked" (BRC-189 §6.1).
#
#     4. A PERSONAL TRUST DECISION (BRC-189 §11.2/§16.3)
#        TrustPolicy{trust_level 1..2560, anchors (<= 256 distinct SEC keys,
#          each trust 1..10)} and trust_decision(policy, subject, evidence):
#          * ignore certificates whose issuer is absent from the selected
#            list (unknown trust = zero contribution, never an error, never
#            qualification);
#          * group evidence by subject identity key;
#          * dedup by (type, serialNumber, certifier);
#          * sum the weights of DISTINCT selected issuer keys, once per
#            issuer per subject;
#          * Qualifies iff the sum is >= trust_level.
#        Certificates carrying Revoked{} evidence are EXCLUDED from the
#        current weight sum (BRC-189 §6.1: the verifier MUST reject a
#        certificate as current with authenticated spent evidence). The
#        decision reports the worst observed revocation status across the
#        contributing set (StatusUnavailable > NotObservedRevoked >
#        RevocationDisabled); an empty contributing set reports
#        StatusUnavailable{} (no current status evidence, never a green
#        light).
#
#   Certificate request records (BRC-189 §5.2 / BRC-103 negotiation shape):
#     CertificateRequest{certifiers (>= 1, 33-byte compressed SEC shape),
#       requested (>= 1 entries of TypeFields{cert_type (32 bytes), fields
#       (>= 1, names 1..50 UTF-8 bytes, no duplicates within an entry, no
#       duplicate type entries)}]}.
#
# WHAT THIS MODULE IS NOT
#   * No overlay query execution, no ls_identity pagination, no dedup of
#     outputs at a service, no forceRefresh handling (an in-process Wallet
#     Toolbox extension, not a BRC-100 argument object — recorded as GAP),
#     no issuer registration/HTTPS fetch of metanet.trust manifests (BRC-68
#     is a transport of proposals; selection stays the user's).
#   * No signature verification, no decryption, no revocation chain reads:
#     ports report Unavailable{}; a revocation CHECK is an adapter duty.
#   * No JSON parse or emit; attribute maps travel as typed entries.
#   * No contact storage or resolution (§12); no registration requests
#     (§15); no public revelation lifecycle (§7/§8).
#   * The word "trusted" here is ALWAYS the caller's supplied policy, never
#     this module's judgment; an unselected issuer's assertion is carried,
#     contributes exactly zero, and is never erased.
# ==============================================================================

type IdentityError is Data:
  BadIdentityKey{}         # not a 33-byte compressed SEC key (02/03 prefix)
  BadAttributeName{}       # empty or > 50 UTF-8 bytes
  BadAttributeValue{}      # empty or > 500 UTF-8 bytes
  TooFewAttributes{}       # discoverByAttributes requires >= 1 attribute
  TooManyAttributes{}      # > 32 attributes (BRC-189 §10.2 issuer partition)
  DuplicateAttribute{}     # the same field name twice (case-sensitive)
  BadLimit{}               # limit present but not 1..10000
  BadCertificateType{}     # not exactly 32 bytes
  BadSerialNumber{}        # not exactly 32 bytes
  BadCertifierKey{}        # not a 33-byte compressed SEC key
  BadFieldName{}           # empty or > 50 UTF-8 bytes
  EmptyFieldList{}         # a requested certificate type with zero fields
  DuplicateField{}         # the same field name twice within one type entry
  DuplicateTypeEntry{}     # the same certificate type requested twice
  EmptyRequest{}           # zero certifiers or zero requested type entries
  BadTrustLevel{}          # threshold not 1..2560, or anchor trust not 1..10
  DuplicateAnchor{}        # the same issuer identity key listed twice
  TooManyAnchors{}         # more than 256 issuers (settings validation)
  BadEvidence{}            # evidence record malformed (SEC shape)
  MissingDependency{}

type RevocationStatus is Data:
  RevocationDisabled{}     # all-zero txid with index zero — the issuer opted out; NOT a "check succeeded"
  NotObservedRevoked{}     # current check found no spend evidence (stated policy required)
  StatusUnavailable{}      # status could not be established; explicit unknown, never "fine"
  Revoked{}                # authenticated evidence the outpoint is spent; MUST NOT be relied on as current

type DiscoverByIdentityKeyRequest is Data:
  DiscoverByIdentityKeyRequest{identity_key: +List<U32>, limit: Maybe<&2, U32>, offset: U32, seek_permission: Maybe<&2, Bool>}

type AttributeEntry is Data:
  AttributeEntry{name: +List<U32>, value: +List<U32>}

type DiscoverByAttributesRequest is Data:
  DiscoverByAttributesRequest{attributes: +List<AttributeEntry>, limit: Maybe<&2, U32>, offset: U32, seek_permission: Maybe<&2, Bool>}

type KeySelection is Data:
  KeySelection{identity_key: +List<U32>}

type AssertionEvidence is Data:
  AssertionEvidence{subject: +List<U32>, certifier: +List<U32>, cert_type: +List<U32>, serial_number: +List<U32>, revocation: RevocationStatus}

type TypeFields is Data:
  TypeFields{cert_type: +List<U32>, fields: +List<+List<U32>>}

type CertificateRequest is Data:
  CertificateRequest{certifiers: +List<+List<U32>>, requested: +List<TypeFields>}

type TrustAnchor is Data:
  TrustAnchor{identity_key: +List<U32>, trust: U32}

type TrustPolicy is Data:
  TrustPolicy{trust_level: U32, anchors: +List<TrustAnchor>}

type TrustDecision is Data:
  Qualifies{weight: U32, revocation: RevocationStatus}
  DoesNotQualify{weight: U32, revocation: RevocationStatus}

# ==============================================================================
# Small helpers (callees first)
# ==============================================================================

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def exactly(+n: Nat, +xs: +List<U32>) -> Bool:
  Nat.is_eq(List.length(&2, U32, xs), n)

def list_len(+xs: +List<U32>) -> Nat:
  List.length(&2, U32, xs)

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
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

def sec_prefix_ok(+sec: +List<U32>) -> Bool:
  match sec:
    case +p <> _:
      U32.is_eq(p, 2) || U32.is_eq(p, 3)
    case Nil{}:
      False{}

def sec_shape_go(+len_ok: Bool, +prefix_ok: Bool) -> Bool:
  len_ok && prefix_ok

def sec_shape_ok(+sec: +List<U32>) -> Bool:
  sec_shape_go(exactly(33n, sec), sec_prefix_ok(sec))

def utf8_in(+xs: +List<U32>, +min_b: Nat, +max_b: Nat) -> Bool:
  Nat.is_le(min_b, list_len(xs)) && Nat.is_le(list_len(xs), max_b) && Common.utf8_validate(xs)

def any_eq(+xs: +List<+List<U32>>, +needle: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case +h <> t:
      bytes_eq(h, needle) || any_eq(t, needle)

def count_lists(+xs: +List<+List<U32>>) -> Nat:
  match xs:
    case Nil{}:
      0n
    case _ <> t:
      (1n + count_lists(t) : Nat)

def count_anchors(+xs: +List<TrustAnchor>) -> Nat:
  match xs:
    case Nil{}:
      0n
    case _ <> t:
      (1n + count_anchors(t) : Nat)

def in_u32(+x: U32, +lo: U32, +hi: U32) -> Bool:
  (U32.is_ge(x, lo) && U32.is_le(x, hi))

# ==============================================================================
# 1. Discovery records
# ==============================================================================

def limit_gate2.go(+ok: Bool) -> Result<&2, &2, IdentityError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadLimit{}}

def limit_gate.go(+lim: Maybe<&2, U32>) -> Result<&2, &2, IdentityError, Unit>:
  match lim:
    case None{}:
      Done{Unit{}}
    case Some{v}:
      limit_gate2.go(in_u32(v, 1, 10000))

def sec_key_gate.go(+sec: +List<U32>, +ok: Bool) -> Result<&2, &2, IdentityError, +List<U32>>:
  match ok:
    case True{}:
      Done{sec}
    case False{}:
      Fail{BadIdentityKey{}}

def certifier_key_gate.go(+sec: +List<U32>, +ok: Bool) -> Result<&2, &2, IdentityError, +List<U32>>:
  match ok:
    case True{}:
      Done{sec}
    case False{}:
      Fail{BadCertifierKey{}}

def discover_by_identity_key.go(+key_ok: Result<&2, &2, IdentityError, +List<U32>>, +limit_result: Result<&2, &2, IdentityError, Unit>, +identity_key: +List<U32>, +limit: Maybe<&2, U32>, +offset: U32, +seek_permission: Maybe<&2, Bool>) -> Result<&2, &2, IdentityError, DiscoverByIdentityKeyRequest>:
  match key_ok:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      match limit_result:
        case Fail{e}:
          Fail{e}
        case Done{_}:
          Done{DiscoverByIdentityKeyRequest{identity_key, limit, offset, seek_permission}}

def discover_by_identity_key(+identity_key: +List<U32>, +limit: Maybe<&2, U32>, +offset: U32, +seek_permission: Maybe<&2, Bool>) -> Result<&2, &2, IdentityError, DiscoverByIdentityKeyRequest>:
  discover_by_identity_key.go(sec_key_gate.go(identity_key, sec_shape_ok(identity_key)), limit_gate.go(limit), identity_key, limit, offset, seek_permission)

def attribute_entry.go(+name_ok: Bool, +value_ok: Bool, +name: +List<U32>, +value: +List<U32>) -> Result<&2, &2, IdentityError, AttributeEntry>:
  match name_ok:
    case False{}:
      Fail{BadAttributeName{}}
    case True{}:
      match value_ok:
        case False{}:
          Fail{BadAttributeValue{}}
        case True{}:
          Done{AttributeEntry{name, value}}

def attribute_entry(+name: +List<U32>, +value: +List<U32>) -> Result<&2, &2, IdentityError, AttributeEntry>:
  attribute_entry.go(utf8_in(name, 1n, 50n), utf8_in(value, 1n, 500n), name, value)

def names_no_dupes(+attributes: +List<AttributeEntry>, +seen: +List<+List<U32>>) -> Bool:
  match attributes:
    case Nil{}:
      True{}
    case +h <> t:
      match h:
        case AttributeEntry{name, +value}:
          notb(any_eq(seen, name)) && names_no_dupes(t, Con{name, seen})

def count_attributes(+xs: +List<AttributeEntry>) -> Nat:
  match xs:
    case Nil{}:
      0n
    case _ <> t:
      (1n + count_attributes(t) : Nat)

def attributes_gate.go(+at_least_one: Bool, +too_many: Bool, +no_dupes: Bool, +attributes: +List<AttributeEntry>) -> Result<&2, &2, IdentityError, +List<AttributeEntry>>:
  match at_least_one:
    case False{}:
      Fail{TooFewAttributes{}}
    case True{}:
      match too_many:
        case True{}:
          Fail{TooManyAttributes{}}
        case False{}:
          match no_dupes:
            case True{}:
              Done{attributes}
            case False{}:
              Fail{DuplicateAttribute{}}

def first_error(+acc: Maybe<&2, IdentityError>, +name_ok: Bool, +value_ok: Bool) -> Maybe<&2, IdentityError>:
  match acc:
    case Some{e}:
      Some{e}
    case None{}:
      match name_ok:
        case False{}:
          Some{BadAttributeName{}}
        case True{}:
          match value_ok:
            case False{}:
              Some{BadAttributeValue{}}
            case True{}:
              None{}

def entries_error(+attributes: +List<AttributeEntry>, +acc: Maybe<&2, IdentityError>) -> Maybe<&2, IdentityError>:
  match attributes:
    case Nil{}:
      acc
    case +h <> t:
      match h:
        case AttributeEntry{name, value}:
          entries_error(t, first_error(acc, utf8_in(name, 1n, 50n), utf8_in(value, 1n, 500n)))

def entries_gate.go(+first: Maybe<&2, IdentityError>) -> Result<&2, &2, IdentityError, Unit>:
  match first:
    case None{}:
      Done{Unit{}}
    case Some{e}:
      Fail{e}

def discover_by_attributes.go(+gate: Result<&2, &2, IdentityError, +List<AttributeEntry>>, +entries_ok: Result<&2, &2, IdentityError, Unit>, +limit_result: Result<&2, &2, IdentityError, Unit>, +attributes: +List<AttributeEntry>, +limit: Maybe<&2, U32>, +offset: U32, +seek_permission: Maybe<&2, Bool>) -> Result<&2, &2, IdentityError, DiscoverByAttributesRequest>:
  match gate:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      match entries_ok:
        case Fail{e}:
          Fail{e}
        case Done{_}:
          match limit_result:
            case Fail{e}:
              Fail{e}
            case Done{_}:
              Done{DiscoverByAttributesRequest{attributes, limit, offset, seek_permission}}

def discover_by_attributes(+attributes: +List<AttributeEntry>, +limit: Maybe<&2, U32>, +offset: U32, +seek_permission: Maybe<&2, Bool>) -> Result<&2, &2, IdentityError, DiscoverByAttributesRequest>:
  +count = count_attributes(attributes)
  +at_least_one = Nat.is_le(1n, count)
  +too_many = Nat.is_le(33n, count)
  discover_by_attributes.go(attributes_gate.go(at_least_one, too_many, names_no_dupes(attributes, Nil{}), attributes), entries_gate.go(entries_error(attributes, None{})), limit_gate.go(limit), attributes, limit, offset, seek_permission)

# ==============================================================================
# 2. KeySelection (a selected key — nothing more)
# ==============================================================================

def key_selection.go(+ok: Bool, +identity_key: +List<U32>) -> Result<&2, &2, IdentityError, KeySelection>:
  match ok:
    case True{}:
      Done{KeySelection{identity_key}}
    case False{}:
      Fail{BadIdentityKey{}}

def key_selection(+identity_key: +List<U32>) -> Result<&2, &2, IdentityError, KeySelection>:
  key_selection.go(sec_shape_ok(identity_key), identity_key)

# ==============================================================================
# 3. AssertionEvidence (a supplied, evidence-backed assertion)
# ==============================================================================

def cert_type_gate.go(+t: +List<U32>, +ok: Bool) -> Result<&2, &2, IdentityError, +List<U32>>:
  match ok:
    case True{}:
      Done{t}
    case False{}:
      Fail{BadCertificateType{}}

def serial_gate.go(+s: +List<U32>, +ok: Bool) -> Result<&2, &2, IdentityError, +List<U32>>:
  match ok:
    case True{}:
      Done{s}
    case False{}:
      Fail{BadSerialNumber{}}

def assertion_evidence.go(+subject: Result<&2, &2, IdentityError, +List<U32>>, +certifier: Result<&2, &2, IdentityError, +List<U32>>, +cert_type: Result<&2, &2, IdentityError, +List<U32>>, +serial_number: Result<&2, &2, IdentityError, +List<U32>>, +subject_bytes: +List<U32>, +certifier_bytes: +List<U32>, +cert_type_bytes: +List<U32>, +serial_bytes: +List<U32>, +revocation: RevocationStatus) -> Result<&2, &2, IdentityError, AssertionEvidence>:
  match subject:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      match certifier:
        case Fail{e}:
          Fail{e}
        case Done{_}:
          match cert_type:
            case Fail{e}:
              Fail{e}
            case Done{_}:
              match serial_number:
                case Fail{e}:
                  Fail{e}
                case Done{_}:
                  Done{AssertionEvidence{subject_bytes, certifier_bytes, cert_type_bytes, serial_bytes, revocation}}

def assertion_evidence(+subject: +List<U32>, +certifier: +List<U32>, +cert_type: +List<U32>, +serial_number: +List<U32>, +revocation: RevocationStatus) -> Result<&2, &2, IdentityError, AssertionEvidence>:
  assertion_evidence.go(
    sec_key_gate.go(subject, sec_shape_ok(subject)),
    certifier_key_gate.go(certifier, sec_shape_ok(certifier)),
    cert_type_gate.go(cert_type, exactly(32n, cert_type)),
    serial_gate.go(serial_number, exactly(32n, serial_number)),
    subject, certifier, cert_type, serial_number, revocation)

def revocation_rank(+r: RevocationStatus) -> U32:
  match r:
    case RevocationDisabled{}:
      1
    case NotObservedRevoked{}:
      2
    case StatusUnavailable{}:
      3
    case Revoked{}:
      4

# ==============================================================================
# 4. Certificate request records (BRC-189 §5.2 / BRC-103 negotiation)
# ==============================================================================

def certifiers_go(+certifiers: +List<+List<U32>>, +acc: Bool) -> Bool:
  match certifiers:
    case Nil{}:
      acc
    case +h <> t:
      certifiers_go(t, acc && sec_shape_ok(h))

def fields_all_ok(+fields: +List<+List<U32>>) -> Bool:
  match fields:
    case Nil{}:
      True{}
    case +h <> t:
      utf8_in(h, 1n, 50n) && fields_all_ok(t)

def field_names_no_dupes(+fields: +List<+List<U32>>, +seen: +List<+List<U32>>) -> Bool:
  match fields:
    case Nil{}:
      True{}
    case +h <> t:
      notb(any_eq(seen, h)) && field_names_no_dupes(t, Con{h, seen})

def types_no_dupes(+types: +List<+List<U32>>, +seen: +List<+List<U32>>) -> Bool:
  match types:
    case Nil{}:
      True{}
    case +h <> t:
      notb(any_eq(seen, h)) && types_no_dupes(t, Con{h, seen})

def requested_types(+requested: +List<TypeFields>) -> +List<+List<U32>>:
  match requested:
    case Nil{}:
      Nil{}
    case +h <> t:
      match h:
        case TypeFields{cert_type, +fields}:
          Con{cert_type, requested_types(t)}

def type_fields.go(+type_ok: Bool, +at_least_one: Bool, +all_ok: Bool, +no_dupes: Bool, +cert_type: +List<U32>, +fields: +List<+List<U32>>) -> Result<&2, &2, IdentityError, TypeFields>:
  match type_ok:
    case False{}:
      Fail{BadCertificateType{}}
    case True{}:
      match at_least_one:
        case False{}:
          Fail{EmptyFieldList{}}
        case True{}:
          match all_ok:
            case False{}:
              Fail{BadFieldName{}}
            case True{}:
              match no_dupes:
                case True{}:
                  Done{TypeFields{cert_type, fields}}
                case False{}:
                  Fail{DuplicateField{}}

def type_fields(+cert_type: +List<U32>, +fields: +List<+List<U32>>) -> Result<&2, &2, IdentityError, TypeFields>:
  +count = List.length(&2, +List<U32>, fields)
  type_fields.go(exactly(32n, cert_type), Nat.is_le(1n, count), fields_all_ok(fields), field_names_no_dupes(fields, Nil{}), cert_type, fields)

def keep_or(+acc: Maybe<&2, IdentityError>, +e: IdentityError) -> Maybe<&2, IdentityError>:
  match acc:
    case Some{x}:
      Some{x}
    case None{}:
      Some{e}

def entry_error.pick(+type_ok: Bool, +at_least_one: Bool, +names_ok: Bool, +no_dupes: Bool, +acc: Maybe<&2, IdentityError>) -> Maybe<&2, IdentityError>:
  match type_ok:
    case False{}:
      keep_or(acc, BadCertificateType{})
    case True{}:
      match at_least_one:
        case False{}:
          keep_or(acc, EmptyFieldList{})
        case True{}:
          match names_ok:
            case False{}:
              keep_or(acc, BadFieldName{})
            case True{}:
              match no_dupes:
                case True{}:
                  acc
                case False{}:
                  keep_or(acc, DuplicateField{})

def entry_error(+acc: Maybe<&2, IdentityError>, +tf: TypeFields) -> Maybe<&2, IdentityError>:
  match tf:
    case TypeFields{cert_type, fields}:
      +at_least_one = Nat.is_le(1n, List.length(&2, +List<U32>, fields))
      entry_error.pick(exactly(32n, cert_type), at_least_one, fields_all_ok(fields), field_names_no_dupes(fields, Nil{}), acc)

def requested_error(+requested: +List<TypeFields>, +acc: Maybe<&2, IdentityError>) -> Maybe<&2, IdentityError>:
  match requested:
    case Nil{}:
      acc
    case +h <> t:
      requested_error(t, entry_error(acc, h))

def certifiers_gate.go(+nonempty: Bool, +all_ok: Bool, +certifiers: +List<+List<U32>>) -> Result<&2, &2, IdentityError, +List<+List<U32>>>:
  match nonempty:
    case False{}:
      Fail{EmptyRequest{}}
    case True{}:
      match all_ok:
        case True{}:
          Done{certifiers}
        case False{}:
          Fail{BadCertifierKey{}}

def requested_error_gate.go(+first: Maybe<&2, IdentityError>) -> Result<&2, &2, IdentityError, Unit>:
  match first:
    case None{}:
      Done{Unit{}}
    case Some{e}:
      Fail{e}

def certificate_request.go(+certifiers_ok: Result<&2, &2, IdentityError, +List<+List<U32>>>, +content_ok: Result<&2, &2, IdentityError, Unit>, +at_least_one: Bool, +no_dup_types: Bool, +requested: +List<TypeFields>, +certifiers: +List<+List<U32>>) -> Result<&2, &2, IdentityError, CertificateRequest>:
  match certifiers_ok:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      match content_ok:
        case Fail{e}:
          Fail{e}
        case Done{_}:
          match at_least_one:
            case False{}:
              Fail{EmptyRequest{}}
            case True{}:
              match no_dup_types:
                case True{}:
                  Done{CertificateRequest{certifiers, requested}}
                case False{}:
                  Fail{DuplicateTypeEntry{}}

def certificate_request(+certifiers: +List<+List<U32>>, +requested: +List<TypeFields>) -> Result<&2, &2, IdentityError, CertificateRequest>:
  +types = requested_types(requested)
  +at_least_one = Nat.is_le(1n, List.length(&2, +List<U32>, types))
  +no_dup_types = types_no_dupes(types, Nil{})
  +all_ok = certifiers_go(certifiers, True{})
  +nonempty = Nat.is_le(1n, count_lists(certifiers))
  certificate_request.go(certifiers_gate.go(nonempty, all_ok, certifiers), requested_error_gate.go(requested_error(requested, None{})), at_least_one, no_dup_types, requested, certifiers)

# ==============================================================================
# 5. Personal trust decision (BRC-189 §11.2 / §16.3)
# ==============================================================================

def select_u32.go(+choose: Bool, +a: U32, +b: U32) -> U32:
  match choose:
    case True{}:
      a
    case False{}:
      b

def select_u32(+choose: Bool, +a: U32, +b: U32) -> U32:
  select_u32.go(choose, a, b)

def anchor_weight.go(+anchors: +List<TrustAnchor>, +certifier: +List<U32>, +acc: U32) -> U32:
  match anchors:
    case Nil{}:
      acc
    case +h <> t:
      match h:
        case TrustAnchor{identity_key, trust}:
          anchor_weight.go(t, certifier, select_u32(bytes_eq(identity_key, certifier), trust, acc))

def anchor_weight(+policy: TrustPolicy, +certifier: +List<U32>) -> U32:
  match policy:
    case TrustPolicy{+trust_level, +anchors}:
      anchor_weight.go(anchors, certifier, 0)

def pair_eq(+a: AssertionEvidence, +b: AssertionEvidence) -> Bool:
  match a b:
    case AssertionEvidence{+subject_a, +certifier_a, +type_a, +serial_a, +revocation_a} AssertionEvidence{+subject_b, +certifier_b, +type_b, +serial_b, +revocation_b}:
      bytes_eq(type_a, type_b) && bytes_eq(serial_a, serial_b) && bytes_eq(certifier_a, certifier_b)

def has_pair(+seen: +List<AssertionEvidence>, +e: AssertionEvidence) -> Bool:
  match seen:
    case Nil{}:
      False{}
    case +h <> t:
      pair_eq(h, e) || has_pair(t, e)


def add_if_new.go(+dup: Bool, +seen: +List<AssertionEvidence>, +h: AssertionEvidence) -> +List<AssertionEvidence>:
  match dup:
    case True{}:
      seen
    case False{}:
      Con{h, seen}

def add_if_new(+seen: +List<AssertionEvidence>, +h: AssertionEvidence) -> +List<AssertionEvidence>:
  add_if_new.go(has_pair(seen, h), seen, h)


def dedup_pair.go(+evidence: +List<AssertionEvidence>, +seen: +List<AssertionEvidence>) -> +List<AssertionEvidence>:
  match evidence:
    case Nil{}:
      seen
    case +h <> t:
      dedup_pair.go(t, add_if_new(seen, h))

def add_if_subject.go(+eq: Bool, +h: AssertionEvidence, +acc: +List<AssertionEvidence>) -> +List<AssertionEvidence>:
  match eq:
    case True{}:
      Con{h, acc}
    case False{}:
      acc

def subject_matches(+evidence: +List<AssertionEvidence>, +subject: +List<U32>, +acc: +List<AssertionEvidence>) -> +List<AssertionEvidence>:
  match evidence:
    case Nil{}:
      acc
    case +h <> t:
      match h:
        case AssertionEvidence{+s, +certifier, +cert_type, +serial_number, +revocation}:
          subject_matches(t, subject, add_if_subject.go(bytes_eq(s, subject), h, acc))

def contributing(+evidence: +List<AssertionEvidence>, +acc: +List<AssertionEvidence>) -> +List<AssertionEvidence>:
  match evidence:
    case Nil{}:
      acc
    case +h <> t:
      match h:
        case AssertionEvidence{+subject, +certifier, +cert_type, +serial_number, revocation}:
          match revocation:
            case Revoked{}:
              contributing(t, acc)
            case _:
              contributing(t, Con{h, acc})

def add_issuer_if_new.go(+eq: Bool, +certifier: +List<U32>, +acc: +List<+List<U32>>) -> +List<+List<U32>>:
  match eq:
    case True{}:
      acc
    case False{}:
      Con{certifier, acc}

def distinct_issuers.go(+evidence: +List<AssertionEvidence>, +seen: +List<+List<U32>>, +acc: +List<+List<U32>>) -> +List<+List<U32>>:
  match evidence:
    case Nil{}:
      acc
    case +h <> t:
      match h:
        case AssertionEvidence{+subject, +certifier, +cert_type, +serial_number, +revocation}:
          distinct_issuers.go(t, Con{certifier, seen}, add_issuer_if_new.go(any_eq(seen, certifier), certifier, acc))

def distinct_issuers(+evidence: +List<AssertionEvidence>) -> +List<+List<U32>>:
  distinct_issuers.go(evidence, Nil{}, Nil{})

def max_u32.go(+le: Bool, +a: U32, +b: U32) -> U32:
  match le:
    case True{}:
      b
    case False{}:
      a

def max_u32(+a: U32, +b: U32) -> U32:
  max_u32.go(U32.is_le(a, b), a, b)

def worst_rank(+evidence: +List<AssertionEvidence>, +acc: U32) -> U32:
  match evidence:
    case Nil{}:
      acc
    case +h <> t:
      match h:
        case AssertionEvidence{+subject, +certifier, +cert_type, +serial_number, revocation}:
          worst_rank(t, max_u32(acc, revocation_rank(revocation)))

def sum_anchor_weights(+policy: TrustPolicy, +issuers: +List<+List<U32>>) -> U32:
  match issuers:
    case Nil{}:
      0
    case +h <> t:
      U32.add(anchor_weight(policy, h), sum_anchor_weights(policy, t))

def status_of_rank.go(+eq0: Bool, +eq1: Bool, +eq2: Bool, +eq3: Bool) -> RevocationStatus:
  match eq0:
    case True{}:
      StatusUnavailable{}
    case False{}:
      match eq1:
        case True{}:
          RevocationDisabled{}
        case False{}:
          match eq2:
            case True{}:
              NotObservedRevoked{}
            case False{}:
              match eq3:
                case True{}:
                  StatusUnavailable{}
                case False{}:
                  Revoked{}

def status_of_rank(+rank: U32) -> RevocationStatus:
  status_of_rank.go(U32.is_eq(rank, 0), U32.is_eq(rank, 1), U32.is_eq(rank, 2), U32.is_eq(rank, 3))

def trust_decision.qualify(+le: Bool, +weight: U32, +revocation: RevocationStatus) -> TrustDecision:
  match le:
    case True{}:
      Qualifies{weight, revocation}
    case False{}:
      DoesNotQualify{weight, revocation}

def trust_decision(+policy: TrustPolicy, +subject: +List<U32>, +evidence: +List<AssertionEvidence>) -> TrustDecision:
  match policy:
    case TrustPolicy{trust_level, +anchors}:
      +filtered = subject_matches(evidence, subject, Nil{})
      +current = contributing(filtered, Nil{})
      +deduped = dedup_pair.go(current, Nil{})
      +issuers = distinct_issuers(deduped)
      +weight = sum_anchor_weights(TrustPolicy{trust_level, anchors}, issuers)
      +rank = worst_rank(deduped, 0)
      +revocation = status_of_rank(rank)
      trust_decision.qualify(U32.is_le(trust_level, weight), weight, revocation)

def trust_anchors_dup(+anchors: +List<TrustAnchor>, +seen: +List<+List<U32>>) -> Bool:
  match anchors:
    case Nil{}:
      False{}
    case +h <> t:
      match h:
        case TrustAnchor{identity_key, +trust}:
          any_eq(seen, identity_key) || trust_anchors_dup(t, Con{identity_key, seen})

def trust_anchors_all_ok(+anchors: +List<TrustAnchor>) -> Bool:
  match anchors:
    case Nil{}:
      True{}
    case +h <> t:
      match h:
        case TrustAnchor{identity_key, trust}:
          sec_shape_ok(identity_key) && in_u32(trust, 1, 10) && trust_anchors_all_ok(t)

def anchors_gate.go(+too_many: Bool, +all_ok: Bool, +dup: Bool, +anchors: +List<TrustAnchor>) -> Result<&2, &2, IdentityError, +List<TrustAnchor>>:
  match too_many:
    case True{}:
      Fail{TooManyAnchors{}}
    case False{}:
      match all_ok:
        case False{}:
          Fail{BadTrustLevel{}}
        case True{}:
          match dup:
            case True{}:
              Fail{DuplicateAnchor{}}
            case False{}:
              Done{anchors}

def trust_policy.go(+level_ok: Bool, +anchors_result: Result<&2, &2, IdentityError, +List<TrustAnchor>>, +trust_level: U32) -> Result<&2, &2, IdentityError, TrustPolicy>:
  match level_ok:
    case False{}:
      Fail{BadTrustLevel{}}
    case True{}:
      match anchors_result:
        case Fail{e}:
          Fail{e}
        case Done{anchors}:
          Done{TrustPolicy{trust_level, anchors}}

def trust_policy(+trust_level: U32, +anchors: +List<TrustAnchor>) -> Result<&2, &2, IdentityError, TrustPolicy>:
  trust_policy.go(in_u32(trust_level, 1, 2560),
    anchors_gate.go(Nat.is_le(257n, count_anchors(anchors)), trust_anchors_all_ok(anchors), trust_anchors_dup(anchors, Nil{}), anchors),
    trust_level)

# ==============================================================================
# 5b. Real BRC-52 Certificate Signature & Trust-Policy Verification
# (bsv-plan-proto-identity-markets-real)
# ==============================================================================

def find_anchor_weight.pick(eq: Bool, weight: U32, rest: Maybe<&2, U32>) -> Maybe<&2, U32>:
  match eq:
    case True{}: Some{weight}
    case False{}: rest

def find_anchor_weight(+certifier: +List<U32>, anchors: +List<TrustAnchor>) -> Maybe<&2, U32>:
  match anchors:
    case Nil{}: None{}
    case Con{TrustAnchor{id_key, weight}, rest}:
      find_anchor_weight.pick(Common.bytes_eq(certifier, id_key), weight, find_anchor_weight(certifier, rest))

def verify_identity_certificate.weight(mw: Maybe<&2, U32>) -> Result<&2, &2, Common.Diagnostic, U32>:
  match mw:
    case None{}: Fail{Common.UntrustedAnchor{"certificate certifier not in trust policy anchors"}}
    case Some{w}: Done{w}

def verify_identity_certificate.sig(v: CertsReal.SigValidity, +certifier: +List<U32>, +anchors: +List<TrustAnchor>) -> Result<&2, &2, Common.Diagnostic, U32>:
  match v:
    case CertsReal.SigInvalid{}: Fail{Common.Invalid{"identity certificate signature verification failed"}}
    case CertsReal.SigValid{}: verify_identity_certificate.weight(find_anchor_weight(certifier, anchors))

def verify_identity_certificate(+cert: CertsReal.Certificate, +policy: TrustPolicy) -> Result<&2, &2, Common.Diagnostic, U32>:
  match cert policy:
    case CertsReal.Certificate{t, s, sub, +certifier, rtx, rv, f, sig} TrustPolicy{_, anchors}:
      verify_identity_certificate.sig(
        CertsReal.verify_certificate_signature(CertsReal.Certificate{t, s, sub, certifier, rtx, rv, f, sig}),
        certifier, anchors)

def verify_signed_issuer_statement.ecdsa(r: Result<&2, &2, Common.Diagnostic, Bool>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match r:
    case Fail{e}: Fail{e}
    case Done{True{}}: Done{Unit{}}
    case Done{False{}}: Fail{Common.Invalid{"issuer statement ECDSA signature invalid"}}

def verify_signed_issuer_statement.gate(ok: Bool, +payload: +List<U32>, +sig_der: +List<U32>, +issuer_pub: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case False{}: Fail{Common.Invalid{"invalid issuer public key or payload byte domain"}}
    case True{}: verify_signed_issuer_statement.ecdsa(Common.verify_der_ecdsa(Hash.sha256(payload), sig_der, issuer_pub, False{}))

def verify_signed_issuer_statement(+payload: +List<U32>, +sig_der: +List<U32>, +issuer_pub: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  +ok = Common.bytes_ok(payload) && Common.bytes_ok(sig_der) && Common.sec_compressed_ok(issuer_pub)
  verify_signed_issuer_statement.gate(ok, payload, sig_der, issuer_pub)

# ==============================================================================
# 6. Explicit ports with typed unavailable results (external network/store only)
# ==============================================================================

type IdentityPort is Data:
  Available{}
  Unavailable{}

def overlay_lookup_availability() -> IdentityPort:
  Unavailable{}

def issuer_metadata_availability() -> IdentityPort:
  Available{}

def certificate_store_availability() -> IdentityPort:
  Unavailable{}

def revocation_chain_source_availability() -> IdentityPort:
  Unavailable{}

def needed_backend_result() -> Result<&2, &2, IdentityError, Unit>:
  Fail{MissingDependency{}}
