import Base
import ../primitives/bytes.bend as Bytes
import ../primitives/hash.bend as Hash
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import ../crypto/aes_gcm.bend as Aes
import ../crypto/brc43_contract.bend as Brc43
import ../transactions/outpoint.bend as Outpoint
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as Package
import ./outpoint_metadata.bend as Metadata
import ./messages_real.bend as Msg
import ../protocols/common.bend as Common

# ==============================================================================
# BRC-170/190/198 licensed content records (bsv-plan-cat-licensed-content)
# External entitlement checks and service effects are typed dependencies.
# ==============================================================================

def notb(+b: Bool) -> Bool:
  match b:
    case True{}: False{}
    case False{}: True{}

def list_nonempty(+xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}: False{}
    case _: True{}

def list_len_nat(+xs: +List<U32>) -> Nat:
  List.length(&2, U32, xs)

def list_len_eq(+xs: +List<U32>, n: Nat) -> Bool:
  Nat.is_eq(list_len_nat(xs), n)

def hash32(+bs: +List<U32>) -> Bool:
  (list_len_eq(bs, 32n) && Validated.bytes_ok(bs))

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, eq: Bool) -> Bool:
  match a b:
    case Nil{} Nil{}: eq
    case Nil{} _: False{}
    case _ Nil{}: False{}
    case +x <> xt +y <> yt: bytes_eq.go(xt, yt, eq && U32.is_eq(x, y))

def bytes_eq(a: +List<U32>, b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def repeat_byte.go(n: Nat, +b: U32, acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n: acc
    case 1n+p: repeat_byte.go(p, b, b <> acc)

def repeat_byte(n: Nat, b: U32) -> +List<U32>:
  repeat_byte.go(n, b, Nil{})

def sample32(b: U32) -> +List<U32>:
  repeat_byte(32n, b)

# ------------------------------------------------------------------
# Licensed content record
# ------------------------------------------------------------------

type LicensedContent is Data:
  LicensedContent{
    content_id: +List<U32>,
    license_hash: +List<U32>,
    owner_hash: +List<U32>,
    acquisition_hash: +List<U32>
  }

def licensed_content_valid(+c: LicensedContent) -> Bool:
  match c:
    case LicensedContent{content_id, license_hash, owner_hash, acquisition_hash}:
      +c_ok = hash32(content_id)
      +l_ok = hash32(license_hash)
      +o_ok = hash32(owner_hash)
      +a_ok = hash32(acquisition_hash)
      (c_ok && l_ok && o_ok && a_ok)

# ------------------------------------------------------------------
# Room access record
# ------------------------------------------------------------------

type RoomAccess is Data:
  RoomAccess{
    room_id: +List<U32>,
    accessor_hash: +List<U32>,
    access_token: +List<U32>,
    granted: Bool
  }

def room_access_valid(+r: RoomAccess) -> Bool:
  match r:
    case RoomAccess{room_id, accessor_hash, access_token, granted}:
      +r_ok = hash32(room_id)
      +a_ok = hash32(accessor_hash)
      +t_ok = hash32(access_token)
      (r_ok && a_ok && t_ok && granted)

# ------------------------------------------------------------------
# Acquisition evidence record
# ------------------------------------------------------------------

type AcquisitionEvidence is Data:
  AcquisitionEvidence{
    evidence_id: +List<U32>,
    content_id: +List<U32>,
    purchaser_hash: +List<U32>,
    proof_hash: +List<U32>
  }

def acquisition_evidence_valid(+e: AcquisitionEvidence) -> Bool:
  match e:
    case AcquisitionEvidence{evidence_id, content_id, purchaser_hash, proof_hash}:
      +e_ok = hash32(evidence_id)
      +c_ok = hash32(content_id)
      +p_ok = hash32(purchaser_hash)
      +pr_ok = hash32(proof_hash)
      (e_ok && c_ok && p_ok && pr_ok)

def content_acquisition_consistent(+licensed: LicensedContent, +evidence: AcquisitionEvidence) -> Bool:
  match licensed:
    case LicensedContent{content_id, license_hash, owner_hash, acquisition_hash}:
      match evidence:
        case AcquisitionEvidence{evidence_id, content_id2, purchaser_hash, proof_hash}:
          bytes_eq(content_id, content_id2)

# ------------------------------------------------------------------
# Explicit dependency outcomes
# ------------------------------------------------------------------

type EntitlementOutcome is Data:
  EntitlementUnavailable{why: String}
  EntitlementValid{}
  EntitlementInvalid{why: String}

def entitlement_check() -> EntitlementOutcome:
  EntitlementUnavailable{"entitlement backend not wired"}

type ServiceEffectOutcome is Data:
  ServiceEffectUnavailable{why: String}
  ServiceEffectValid{}
  ServiceEffectInvalid{why: String}

def service_effect() -> ServiceEffectOutcome:
  ServiceEffectUnavailable{"service effect backend not wired"}

# ------------------------------------------------------------------
# Samples
# ------------------------------------------------------------------

def sample_licensed_valid() -> LicensedContent:
  LicensedContent{sample32(1), sample32(2), sample32(3), sample32(4)}

def sample_licensed_invalid() -> LicensedContent:
  LicensedContent{256 <> repeat_byte(31n, 1), sample32(2), sample32(3), sample32(4)}

def sample_room_valid() -> RoomAccess:
  RoomAccess{sample32(5), sample32(6), sample32(7), True{}}

def sample_room_invalid() -> RoomAccess:
  RoomAccess{sample32(5), sample32(6), sample32(7), False{}}

def sample_acq_valid() -> AcquisitionEvidence:
  AcquisitionEvidence{sample32(8), sample32(9), sample32(10), sample32(11)}

def sample_acq_invalid() -> AcquisitionEvidence:
  AcquisitionEvidence{256 <> repeat_byte(31n, 8), sample32(9), sample32(10), sample32(11)}

def sample_acq_context_match() -> AcquisitionEvidence:
  AcquisitionEvidence{sample32(8), sample32(1), sample32(10), sample32(11)}

def sample_acq_context_mismatch() -> AcquisitionEvidence:
  AcquisitionEvidence{sample32(8), sample32(9), sample32(10), sample32(11)}

def entitlement_name(o: EntitlementOutcome) -> String:
  match o:
    case EntitlementUnavailable{_}: "EntitlementUnavailable"
    case EntitlementValid{}: "EntitlementValid"
    case EntitlementInvalid{_}: "EntitlementInvalid"

def service_effect_name(o: ServiceEffectOutcome) -> String:
  match o:
    case ServiceEffectUnavailable{_}: "ServiceEffectUnavailable"
    case ServiceEffectValid{}: "ServiceEffectValid"
    case ServiceEffectInvalid{_}: "ServiceEffectInvalid"

# ==============================================================================
# BRC-170 Locked Content Header (LCH) & BRC-198 Overlay/Covenant Settlement
# Pure verification: file framing, object preimages/IDs, BRC-77 signed objects,
# half-open validity intervals, segmented AES-256-GCM decryption & CEK grants,
# and BRC-198 settlement packet/binding verification.
# ==============================================================================

type LchError is Data:
  LchBadBytes{}
  LchBadMagic{}
  LchTruncated{}
  LchHeaderLengthOverflow{}
  LchCiphertextLengthMismatch{}
  LchCiphertextDigestMismatch{}
  LchSignatureFailed{error: Msg.MsgError}
  LchRequiresAnyoneVerifier{}
  LchSignerRoleMismatch{}
  LchInvalidValidityWindow{}
  LchNotYetValid{}
  LchExpired{}
  LchInvalidDescriptor{}
  LchInvalidKeyPeriods{}
  LchKeyCommitmentMismatch{}
  LchSegmentOutOfRange{}
  LchSegmentLengthMismatch{}
  LchDecryptionFailed{error: Aes.GcmError}
  LchBadKeyGrantVersion{}
  LchBadKeyGrantPayload{}
  LchKeyGrantSenderMismatch{}
  LchKeyGrantSubjectMismatch{}
  LchSettlementBindingMismatch{}
  LchRecoveryWindowTooShort{}
  LchOverflow{}

type LchFrame is Data:
  LchFrame{header_cbor: +List<U32>, ciphertext: +List<U32>}

type LchObjectType is Data:
  LchAsset{}
  LchHeader{}
  LchAuthority{}
  LchOffer{}
  LchSelection{}
  LchLicenseRequest{}
  LchQuote{}
  LchPaymentDemand{}
  LchPaymentReadiness{}
  LchPaymentAuthorization{}
  LchPaymentDelivery{}
  LchPaymentDeliveryRetrieval{}
  LchTransactionEvidence{}
  LchPaymentDeliveryAck{}
  LchPaymentReceipt{}
  LchLicense{}
  LchCompositionRecord{}

type VerifiedLchObject is Data:
  VerifiedLchObject{object_id: +List<U32>, signer: +List<U32>}

type LchKeyPeriod is Data:
  LchKeyPeriod{key_id: +List<U32>, first_segment: U64.U64, segment_count: U64.U64}

type LchSegmentedDescriptor is Data:
  LchSegmentedDescriptor{
    encryption_id: +List<U32>,
    plaintext_length: U64.U64,
    segment_size: U64.U64,
    segment_count: U64.U64,
    ciphertext_length: U64.U64,
    nonce_prefix: +List<U32>,
    key_periods: +List<LchKeyPeriod>
  }

type Brc198SettlementKind is Data:
  Brc198CovenantSettlement{}
  Brc198LookupSettlement{}

type Brc198BindingClaim is Data:
  Brc198BindingClaim{
    request_buyer: +List<U32>,
    license_subject: +List<U32>,
    settlement_buyer: +List<U32>,
    offer_seller: +List<U32>,
    settlement_seller: +List<U32>,
    request_id: +List<U32>,
    settlement_request_id: +List<U32>,
    offer_id: +List<U32>,
    settlement_offer_id: +List<U32>,
    asset_id: +List<U32>,
    settlement_asset_id: +List<U32>,
    duty_uid: String,
    settlement_duty_uid: String,
    release_digest: +List<U32>,
    settlement_release_digest: +List<U32>,
    expected_satoshis: U64.U64,
    settlement_satoshis: U64.U64
  }

# ------------------------------------------------------------------
# Shared byte-splitting and checked U64 arithmetic helpers
# ------------------------------------------------------------------

def lch_add_checked.go(r: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, LchError, U64.U64>:
  match r:
    case Done{v}: Done{v}
    case Fail{_}: Fail{LchOverflow{}}

def lch_add_checked(a: U64.U64, b: U64.U64) -> Result<&2, &2, LchError, U64.U64>:
  lch_add_checked.go(U64.add(a, b))

def lch_sub_checked.go(r: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, LchError, U64.U64>:
  match r:
    case Done{v}: Done{v}
    case Fail{_}: Fail{LchOverflow{}}

def lch_sub_checked(a: U64.U64, b: U64.U64) -> Result<&2, &2, LchError, U64.U64>:
  lch_sub_checked.go(U64.sub(a, b))

type MulState is Data:
  MulState{acc: U64.U64, cur: U64.U64, cur_ov: Bool, b: U64.U64, failed: Bool}

def u64_shr1(x: U64.U64) -> U64.U64:
  match x:
    case U64.U64{+lo, +hi}:
      +carry = U32.shln(U32.and(hi, 1), 31n)
      U64.U64{U32.or(U32.shrn(lo, 1n), carry), U32.shrn(hi, 1n)}

def u64_lsb(x: U64.U64) -> Bool:
  match x:
    case U64.U64{lo, _}: U32.is_eq(U32.and(lo, 1), 1)

def mul_step_double(r: Result<&2, &2, U64.AmountError, U64.U64>, acc: U64.U64, next_b: U64.U64, failed: Bool) -> MulState:
  match r:
    case Done{cur2}: MulState{acc, cur2, False{}, next_b, failed}
    case Fail{_}: MulState{acc, U64.U64{0, 0}, True{}, next_b, failed}

def mul_step_add_res(r: Result<&2, &2, U64.AmountError, U64.U64>, +cur: U64.U64, cur_ov: Bool, next_b: U64.U64) -> MulState:
  match r:
    case Fail{_}: MulState{U64.U64{0, 0}, cur, cur_ov, next_b, True{}}
    case Done{acc2}:
      match cur_ov:
        case True{}: MulState{acc2, U64.U64{0, 0}, True{}, next_b, True{}}
        case False{}: mul_step_double(U64.add(cur, cur), acc2, next_b, False{})

def mul_step_bit(bit: Bool, acc: U64.U64, +cur: U64.U64, cur_ov: Bool, next_b: U64.U64) -> MulState:
  match bit:
    case False{}:
      match cur_ov:
        case True{}: MulState{acc, U64.U64{0, 0}, True{}, next_b, False{}}
        case False{}: mul_step_double(U64.add(cur, cur), acc, next_b, False{})
    case True{}:
      match cur_ov:
        case True{}: MulState{U64.U64{0, 0}, U64.U64{0, 0}, True{}, next_b, True{}}
        case False{}: mul_step_add_res(U64.add(acc, cur), cur, False{}, next_b)

def mul_step_one(st: MulState) -> MulState:
  match st:
    case MulState{acc, cur, cur_ov, +b, failed}:
      match failed:
        case True{}: MulState{acc, cur, cur_ov, b, True{}}
        case False{}: mul_step_bit(u64_lsb(b), acc, cur, cur_ov, u64_shr1(b))

def mul_go(steps: Nat, st: MulState) -> Result<&2, &2, LchError, U64.U64>:
  match steps st:
    case 0n MulState{acc, _, _, _, failed}:
      match failed:
        case True{}: Fail{LchOverflow{}}
        case False{}: Done{acc}
    case 1n+p st:
      mul_go(p, mul_step_one(st))

def lch_mul_checked(a: U64.U64, b: U64.U64) -> Result<&2, &2, LchError, U64.U64>:
  mul_go(64n, MulState{U64.U64{0, 0}, a, False{}, b, False{}})

type SplitAcc is Data:
  SplitAcc{rem: U32, front_rev: +List<U32>, back_rev: +List<U32>}

def split_u32_step(is_zero: Bool, +h: U32, +rem: U32, front_rev: +List<U32>, back_rev: +List<U32>) -> SplitAcc:
  match is_zero:
    case True{}: SplitAcc{0, front_rev, h <> back_rev}
    case False{}: SplitAcc{(rem - 1 : U32), h <> front_rev, back_rev}

def split_u32_finish(ok: Bool, front_rev: +List<U32>, back_rev: +List<U32>) -> Maybe<(+List<U32> & +List<U32>)>:
  match ok:
    case True{}: Some{(List.reverse(&2, U32, front_rev), List.reverse(&2, U32, back_rev))}
    case False{}: None{}

def split_u32_go(xs: +List<U32>, acc: SplitAcc) -> Maybe<(+List<U32> & +List<U32>)>:
  match xs acc:
    case Nil{} SplitAcc{rem, front_rev, back_rev}:
      split_u32_finish(U32.is_eq(rem, 0), front_rev, back_rev)
    case +h <> t SplitAcc{+rem, front_rev, back_rev}:
      split_u32_go(t, split_u32_step(U32.is_eq(rem, 0), h, rem, front_rev, back_rev))

def split_u32(xs: +List<U32>, n: U32) -> Maybe<(+List<U32> & +List<U32>)>:
  split_u32_go(xs, SplitAcc{n, Nil{}, Nil{}})

def list_len_u64.step(r: Result<&2, &2, U64.AmountError, U64.U64>) -> U64.U64:
  match r:
    case Done{v}: v
    case Fail{_}: U64.U64{4294967295, 4294967295}

def list_len_u64.go(xs: +List<U32>, acc: U64.U64) -> U64.U64:
  match xs:
    case Nil{}: acc
    case _ <> t: list_len_u64.go(t, list_len_u64.step(U64.add(acc, U64.U64{1, 0})))

def list_len_u64(xs: +List<U32>) -> U64.U64:
  list_len_u64.go(xs, U64.U64{0, 0})

# ------------------------------------------------------------------
# BRC-170 §1.1 LCH file framing
# ------------------------------------------------------------------

def lch_magic() -> +List<U32>:
  [76, 67, 72, 1]

def parse_lch_file.split(sp: Maybe<(+List<U32> & +List<U32>)>) -> Result<&2, &2, LchError, LchFrame>:
  match sp:
    case None{}: Fail{LchTruncated{}}
    case Some{(hdr, ct)}: Done{LchFrame{hdr, ct}}

def parse_lch_file.len_hi(hi_zero: Bool, lo: U32, rest: +List<U32>) -> Result<&2, &2, LchError, LchFrame>:
  match hi_zero:
    case False{}: Fail{LchHeaderLengthOverflow{}}
    case True{}: parse_lch_file.split(split_u32(rest, lo))

def parse_lch_file.len(len_opt: Maybe<U64.U64>, rest: +List<U32>) -> Result<&2, &2, LchError, LchFrame>:
  match len_opt:
    case None{}: Fail{LchTruncated{}}
    case Some{U64.U64{lo, hi}}: parse_lch_file.len_hi(U32.is_eq(hi, 0), lo, rest)

def parse_lch_file.len_split(sp: Maybe<(+List<U32> & +List<U32>)>) -> Result<&2, &2, LchError, LchFrame>:
  match sp:
    case None{}: Fail{LchTruncated{}}
    case Some{(len_bytes, rest)}: parse_lch_file.len(U64.from_be_bytes(len_bytes), rest)

def parse_lch_file.magic(ok: Bool, after_magic: +List<U32>) -> Result<&2, &2, LchError, LchFrame>:
  match ok:
    case False{}: Fail{LchBadMagic{}}
    case True{}: parse_lch_file.len_split(split_u32(after_magic, 8))

def parse_lch_file.head(sp: Maybe<(+List<U32> & +List<U32>)>) -> Result<&2, &2, LchError, LchFrame>:
  match sp:
    case None{}: Fail{LchTruncated{}}
    case Some{(magic, after_magic)}: parse_lch_file.magic(bytes_eq(magic, lch_magic()), after_magic)

def parse_lch_file.bytes(ok: Bool, bytes: +List<U32>) -> Result<&2, &2, LchError, LchFrame>:
  match ok:
    case False{}: Fail{LchBadBytes{}}
    case True{}: parse_lch_file.head(split_u32(bytes, 4))

def parse_lch_file(+bytes: +List<U32>) -> Result<&2, &2, LchError, LchFrame>:
  parse_lch_file.bytes(Validated.bytes_ok(bytes), bytes)

def verify_lch_ct.digest(ok: Bool, frame: LchFrame) -> Result<&2, &2, LchError, LchFrame>:
  match ok:
    case True{}: Done{frame}
    case False{}: Fail{LchCiphertextDigestMismatch{}}

def verify_lch_ct.len(ok: Bool, +ct: +List<U32>, +expected_digest: +List<U32>, frame: LchFrame) -> Result<&2, &2, LchError, LchFrame>:
  match ok:
    case False{}: Fail{LchCiphertextLengthMismatch{}}
    case True{}: verify_lch_ct.digest(bytes_eq(Hash.sha256(ct), expected_digest), frame)

def verify_lch_ct.present(+full_ct: +List<U32>, +expected_len: U64.U64, +expected_digest: +List<U32>, frame: LchFrame) -> Result<&2, &2, LchError, LchFrame>:
  verify_lch_ct.len(Common.u64_eq(list_len_u64(full_ct), expected_len), full_ct, expected_digest, frame)

def verify_lch_ct.nonempty(ct: +List<U32>, +expected_len: U64.U64, +expected_digest: +List<U32>, has_locator: Bool, frame: LchFrame) -> Result<&2, &2, LchError, LchFrame>:
  match ct:
    case Nil{}:
      match has_locator:
        case True{}: Done{frame}
        case False{}: Fail{LchCiphertextLengthMismatch{}}
    case +h <> t:
      verify_lch_ct.present(h <> t, expected_len, expected_digest, frame)

def verify_lch_container_ciphertext.go(d_ok: Bool, +frame: LchFrame, +expected_len: U64.U64, +expected_digest: +List<U32>, has_locator: Bool) -> Result<&2, &2, LchError, LchFrame>:
  match d_ok:
    case False{}: Fail{LchBadBytes{}}
    case True{}:
      match frame:
        case LchFrame{hdr, ct}:
          verify_lch_ct.nonempty(ct, expected_len, expected_digest, has_locator, LchFrame{hdr, ct})

def verify_lch_container_ciphertext(+frame: LchFrame, +expected_len: U64.U64, +expected_digest: +List<U32>, has_locator: Bool) -> Result<&2, &2, LchError, LchFrame>:
  verify_lch_container_ciphertext.go(Common.hash32_ok(expected_digest), frame, expected_len, expected_digest, has_locator)

# ------------------------------------------------------------------
# BRC-170 §§2.1–2.2 Object preimages, IDs and BRC-77 signed objects
# ------------------------------------------------------------------

def lch_type_name_bytes(t: LchObjectType) -> +List<U32>:
  match t:
    case LchAsset{}: [97, 115, 115, 101, 116]
    case LchHeader{}: [104, 101, 97, 100, 101, 114]
    case LchAuthority{}: [97, 117, 116, 104, 111, 114, 105, 116, 121]
    case LchOffer{}: [111, 102, 102, 101, 114]
    case LchSelection{}: [115, 101, 108, 101, 99, 116, 105, 111, 110]
    case LchLicenseRequest{}: [108, 105, 99, 101, 110, 115, 101, 45, 114, 101, 113, 117, 101, 115, 116]
    case LchQuote{}: [113, 117, 111, 116, 101]
    case LchPaymentDemand{}: [112, 97, 121, 109, 101, 110, 116, 45, 100, 101, 109, 97, 110, 100]
    case LchPaymentReadiness{}: [112, 97, 121, 109, 101, 110, 116, 45, 114, 101, 97, 100, 105, 110, 101, 115, 115]
    case LchPaymentAuthorization{}: [112, 97, 121, 109, 101, 110, 116, 45, 97, 117, 116, 104, 111, 114, 105, 122, 97, 116, 105, 111, 110]
    case LchPaymentDelivery{}: [112, 97, 121, 109, 101, 110, 116, 45, 100, 101, 108, 105, 118, 101, 114, 121]
    case LchPaymentDeliveryRetrieval{}: [112, 97, 121, 109, 101, 110, 116, 45, 100, 101, 108, 105, 118, 101, 114, 121, 45, 114, 101, 116, 114, 105, 101, 118, 97, 108]
    case LchTransactionEvidence{}: [116, 114, 97, 110, 115, 97, 99, 116, 105, 111, 110, 45, 101, 118, 105, 100, 101, 110, 99, 101]
    case LchPaymentDeliveryAck{}: [112, 97, 121, 109, 101, 110, 116, 45, 100, 101, 108, 105, 118, 101, 114, 121, 45, 97, 99, 107]
    case LchPaymentReceipt{}: [112, 97, 121, 109, 101, 110, 116, 45, 114, 101, 99, 101, 105, 112, 116]
    case LchLicense{}: [108, 105, 99, 101, 110, 115, 101]
    case LchCompositionRecord{}: [99, 111, 109, 112, 111, 115, 105, 116, 105, 111, 110, 45, 114, 101, 99, 111, 114, 100]

def lch_preimage.go(ok: Bool, t: LchObjectType, +cbor_body: +List<U32>) -> Result<&2, &2, LchError, +List<U32>>:
  match ok:
    case False{}: Fail{LchBadBytes{}}
    case True{}:
      # "LCH/" || T || "/1" || 0x00 || CBOR(B)
      +prefix = List.append(&2, U32, [76, 67, 72, 47],
        List.append(&2, U32, lch_type_name_bytes(t), [47, 49, 0]))
      Done{List.append(&2, U32, prefix, cbor_body)}

def lch_preimage(t: LchObjectType, +cbor_body: +List<U32>) -> Result<&2, &2, LchError, +List<U32>>:
  lch_preimage.go(Validated.bytes_ok(cbor_body), t, cbor_body)

def lch_object_id(t: LchObjectType, +cbor_body: +List<U32>) -> Result<&2, &2, LchError, +List<U32>>:
  do Result<&2, &2, LchError, +List<U32>>:
    preimage : +List<U32> <- lch_preimage(t, cbor_body)
    Done{Hash.sha256(preimage)}

def lch_is_anyone_verifier(v: +List<U32>) -> Bool:
  match v:
    case +b <> Nil{}: U32.is_eq(b, 0)
    case _: False{}

def lch_verify_signed.done(r: Result<&2, &2, Msg.MsgError, Msg.AuthenticatedSigned>, +preimage: +List<U32>, +signer: +List<U32>) -> Result<&2, &2, LchError, VerifiedLchObject>:
  match r:
    case Fail{e}: Fail{LchSignatureFailed{e}}
    case Done{_}: Done{VerifiedLchObject{Hash.sha256(preimage), signer}}

def lch_verify_signed.role(anyone_ok: Bool, role_ok: Bool, +preimage: +List<U32>, env: Msg.SignedEnvelope, +signer: +List<U32>, +recipient_priv: +List<U32>) -> Result<&2, &2, LchError, VerifiedLchObject>:
  match anyone_ok role_ok:
    case False{} _: Fail{LchRequiresAnyoneVerifier{}}
    case True{} False{}: Fail{LchSignerRoleMismatch{}}
    case True{} True{}: lch_verify_signed.done(Msg.verify_signed(preimage, env, recipient_priv), preimage, signer)

def lch_verify_signed.parsed(parsed: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, +preimage: +List<U32>, +expected_signer: +List<U32>, require_anyone: Bool, +recipient_priv: +List<U32>) -> Result<&2, &2, LchError, VerifiedLchObject>:
  match parsed:
    case Fail{e}: Fail{LchSignatureFailed{e}}
    case Done{Msg.SignedEnvelope{+signer, +verifier, +key_id, +sig}}:
      +anyone_ok = (notb(require_anyone) || lch_is_anyone_verifier(verifier))
      +role_ok = bytes_eq(signer, expected_signer)
      lch_verify_signed.role(anyone_ok, role_ok, preimage, Msg.SignedEnvelope{signer, verifier, key_id, sig}, signer, recipient_priv)

def verify_lch_signed_object.go(key_ok: Bool, t: LchObjectType, +cbor_body: +List<U32>, +sig_wire: +List<U32>, +expected_signer: +List<U32>, require_anyone: Bool, +recipient_priv: +List<U32>) -> Result<&2, &2, LchError, VerifiedLchObject>:
  match key_ok:
    case False{}: Fail{LchSignerRoleMismatch{}}
    case True{}:
      do Result<&2, &2, LchError, VerifiedLchObject>:
        preimage : +List<U32> <- lch_preimage(t, cbor_body)
        lch_verify_signed.parsed(Msg.parse_signed(sig_wire), preimage, expected_signer, require_anyone, recipient_priv)

def verify_lch_signed_object(t: LchObjectType, +cbor_body: +List<U32>, +sig_wire: +List<U32>, +expected_signer: +List<U32>, require_anyone: Bool, +recipient_priv: +List<U32>) -> Result<&2, &2, LchError, VerifiedLchObject>:
  verify_lch_signed_object.go(Common.sec_compressed_ok(expected_signer), t, cbor_body, sig_wire, expected_signer, require_anyone, recipient_priv)

# ------------------------------------------------------------------
# BRC-170 §1.5 Half-open validity interval: notBefore <= now < notAfter
# ------------------------------------------------------------------

def lch_interval_check(win_ok: Bool, started: Bool, before_end: Bool) -> Result<&2, &2, LchError, Unit>:
  match win_ok started before_end:
    case False{} _ _: Fail{LchInvalidValidityWindow{}}
    case True{} False{} _: Fail{LchNotYetValid{}}
    case True{} True{} False{}: Fail{LchExpired{}}
    case True{} True{} True{}: Done{Unit{}}

def lch_interval_active(+not_before: U64.U64, +not_after: Maybe<&2, U64.U64>, +now: U64.U64) -> Result<&2, &2, LchError, Unit>:
  match not_after:
    case None{}: lch_interval_check(True{}, Common.u64_le(not_before, now), True{})
    case Some{end}: lch_interval_check(Common.u64_lt(not_before, end), Common.u64_le(not_before, now), Common.u64_lt(now, end))

# ------------------------------------------------------------------
# BRC-170 §§8.1–8.2 Segmented AES-256-GCM encryption profile
# ------------------------------------------------------------------

def lch_key_id.go(ok: Bool, +cek: +List<U32>) -> Result<&2, &2, LchError, +List<U32>>:
  match ok:
    case False{}: Fail{LchBadBytes{}}
    case True{}:
      # SHA-256("LCH key id v1" || 0x00 || CEK)
      Done{Hash.sha256(List.append(&2, U32, [76, 67, 72, 32, 107, 101, 121, 32, 105, 100, 32, 118, 49, 0], cek))}

def lch_key_id(+cek: +List<U32>) -> Result<&2, &2, LchError, +List<U32>>:
  lch_key_id.go(Common.hash32_ok(cek), cek)

def lch_periods_finish(ok: Bool, end_seg: U64.U64) -> Result<&2, &2, LchError, U64.U64>:
  match ok:
    case False{}: Fail{LchInvalidKeyPeriods{}}
    case True{}: Done{end_seg}

def lch_periods_step(periods: +List<LchKeyPeriod>, ok: Bool, expected_first: U64.U64) -> Result<&2, &2, LchError, U64.U64>:
  match periods:
    case Nil{}: lch_periods_finish(ok, expected_first)
    case LchKeyPeriod{kid, +first, +count} <> t:
      do Result<&2, &2, LchError, U64.U64>:
        next_first : U64.U64 <- lch_add_checked(first, count)
        lch_periods_step(t, ok && Common.hash32_ok(kid) && Common.u64_eq(first, expected_first) && notb(U64.is_zero(count)), next_first)

def lch_periods_check_total(eq: Bool) -> Result<&2, &2, LchError, Unit>:
  match eq:
    case True{}: Done{Unit{}}
    case False{}: Fail{LchInvalidKeyPeriods{}}

def validate_lch_periods(periods: +List<LchKeyPeriod>, +total_segments: U64.U64) -> Result<&2, &2, LchError, Unit>:
  match periods:
    case Nil{}: Fail{LchInvalidKeyPeriods{}}
    case h <> t:
      do Result<&2, &2, LchError, Unit>:
        end_seg : U64.U64 <- lch_periods_step(h <> t, True{}, U64.U64{0, 0})
        lch_periods_check_total(Common.u64_eq(end_seg, total_segments))

def lch_desc_gate(ok: Bool) -> Result<&2, &2, LchError, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{LchInvalidDescriptor{}}

def validate_lch_counts_nonzero(+plaintext_length: U64.U64, +segment_size: U64.U64, +segment_count: U64.U64, +ciphertext_length: U64.U64) -> Result<&2, &2, LchError, Unit>:
  do Result<&2, &2, LchError, Unit>:
    prev : U64.U64 <- lch_sub_checked(segment_count, U64.U64{1, 0})
    +low : U64.U64 <- lch_mul_checked(prev, segment_size)
    rem : U64.U64 <- lch_sub_checked(plaintext_length, low)
    tags : U64.U64 <- lch_mul_checked(segment_count, U64.U64{16, 0})
    expected_ct : U64.U64 <- lch_add_checked(plaintext_length, tags)
    lch_desc_gate(Common.u64_lt(low, plaintext_length) && Common.u64_le(rem, segment_size) && Common.u64_eq(expected_ct, ciphertext_length))

def validate_lch_counts(pt_zero: Bool, +plaintext_length: U64.U64, +segment_size: U64.U64, +segment_count: U64.U64, +ciphertext_length: U64.U64) -> Result<&2, &2, LchError, Unit>:
  match pt_zero:
    case True{}:
      lch_desc_gate(Common.u64_eq(segment_count, U64.U64{1, 0}) && Common.u64_eq(ciphertext_length, U64.U64{16, 0}))
    case False{}:
      validate_lch_counts_nonzero(plaintext_length, segment_size, segment_count, ciphertext_length)

def validate_lch_descriptor(+desc: LchSegmentedDescriptor) -> Result<&2, &2, LchError, Unit>:
  match desc:
    case LchSegmentedDescriptor{enc_id, pt_len, seg_size, seg_count, ct_len, nonce_prefix, periods}:
      do Result<&2, &2, LchError, Unit>:
        _ : Unit <- lch_desc_gate(Common.hash32_ok(enc_id) && list_len_eq(nonce_prefix, 4n) && Validated.bytes_ok(nonce_prefix) && notb(U64.is_zero(seg_size)) && notb(U64.is_zero(seg_count)))
        _ : Unit <- validate_lch_counts(U64.is_zero(pt_len), pt_len, seg_size, seg_count, ct_len)
        validate_lch_periods(periods, seg_count)

def find_period_key.pick(in_range: Bool, +kid: +List<U32>, rest: Result<&2, &2, LchError, +List<U32>>) -> Result<&2, &2, LchError, +List<U32>>:
  match in_range:
    case True{}: Done{kid}
    case False{}: rest

def find_period_key(periods: +List<LchKeyPeriod>, +seg_idx: U64.U64) -> Result<&2, &2, LchError, +List<U32>>:
  match periods:
    case Nil{}: Fail{LchSegmentOutOfRange{}}
    case LchKeyPeriod{+kid, +first, +count} <> t:
      do Result<&2, &2, LchError, +List<U32>>:
        end_seg : U64.U64 <- lch_add_checked(first, count)
        find_period_key.pick(Common.u64_le(first, seg_idx) && Common.u64_lt(seg_idx, end_seg), kid, find_period_key(t, seg_idx))

def lch_segment_pt_len(is_final: Bool, +pt_len: U64.U64, +seg_size: U64.U64, +seg_count: U64.U64) -> Result<&2, &2, LchError, U64.U64>:
  match is_final:
    case False{}: Done{seg_size}
    case True{}:
      do Result<&2, &2, LchError, U64.U64>:
        prev : U64.U64 <- lch_sub_checked(seg_count, U64.U64{1, 0})
        prefix_bytes : U64.U64 <- lch_mul_checked(prev, seg_size)
        lch_sub_checked(pt_len, prefix_bytes)

def lch_segment_aad(+enc_id: +List<U32>, +seg_idx: U64.U64, +seg_count: U64.U64, +pt_len: U64.U64, +key_id: +List<U32>) -> +List<U32>:
  # "LCH A256GCM segmented v1" || 0x00 || encryptionId || uint64be(i) || uint64be(segmentCount) || uint64be(plaintextLength) || keyId
  List.append(&2, U32, [76, 67, 72, 32, 65, 50, 53, 54, 71, 67, 77, 32, 115, 101, 103, 109, 101, 110, 116, 101, 100, 32, 118, 49, 0],
    List.append(&2, U32, enc_id,
      List.append(&2, U32, U64.to_be_bytes(seg_idx),
        List.append(&2, U32, U64.to_be_bytes(seg_count),
          List.append(&2, U32, U64.to_be_bytes(pt_len), key_id)))))

def open_lch_segment.gcm(r: Result<&2, &2, Aes.GcmError, +List<U32>>) -> Result<&2, &2, LchError, +List<U32>>:
  match r:
    case Done{pt}: Done{pt}
    case Fail{e}: Fail{LchDecryptionFailed{e}}

def open_lch_segment.tag_len(ok: Bool, +ct: +List<U32>, +tag: +List<U32>, +iv: +List<U32>, +cek: +List<U32>, +aad: +List<U32>) -> Result<&2, &2, LchError, +List<U32>>:
  match ok:
    case False{}: Fail{LchSegmentLengthMismatch{}}
    case True{}: open_lch_segment.gcm(Aes.aes_gcm_decrypt(ct, tag, iv, cek, aad))

def open_lch_segment.split(sp: Maybe<(+List<U32> & +List<U32>)>, +iv: +List<U32>, +cek: +List<U32>, +aad: +List<U32>) -> Result<&2, &2, LchError, +List<U32>>:
  match sp:
    case None{}: Fail{LchSegmentLengthMismatch{}}
    case Some{(ct, +tag)}:
      open_lch_segment.tag_len(list_len_eq(tag, 16n), ct, tag, iv, cek, aad)

def open_lch_segment.pt_hi(hi_zero: Bool, lo: U32, +record_bytes: +List<U32>, +iv: +List<U32>, +cek: +List<U32>, +aad: +List<U32>) -> Result<&2, &2, LchError, +List<U32>>:
  match hi_zero:
    case False{}: Fail{LchSegmentLengthMismatch{}}
    case True{}: open_lch_segment.split(split_u32(record_bytes, lo), iv, cek, aad)

def open_lch_segment.len_gate(ok: Bool, expected_pt: U64.U64, +record_bytes: +List<U32>, +iv: +List<U32>, +cek: +List<U32>, +aad: +List<U32>) -> Result<&2, &2, LchError, +List<U32>>:
  match ok:
    case False{}: Fail{LchSegmentLengthMismatch{}}
    case True{}:
      match expected_pt:
        case U64.U64{lo, hi}: open_lch_segment.pt_hi(U32.is_eq(hi, 0), lo, record_bytes, iv, cek, aad)

def open_lch_segment.key_gate(ok: Bool) -> Result<&2, &2, LchError, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{LchKeyCommitmentMismatch{}}

def open_lch_segment.idx_gate(ok: Bool) -> Result<&2, &2, LchError, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{LchSegmentOutOfRange{}}

def open_lch_segment.bytes_gate(ok: Bool) -> Result<&2, &2, LchError, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{LchBadBytes{}}

def open_lch_segment.run(+enc_id: +List<U32>, +pt_len: U64.U64, +seg_count: U64.U64, +nonce_prefix: +List<U32>, +expected_kid: +List<U32>, +seg_idx: U64.U64, +expected_pt: U64.U64, +expected_rec: U64.U64, +record_bytes: +List<U32>, +cek: +List<U32>) -> Result<&2, &2, LchError, +List<U32>>:
  +iv = List.append(&2, U32, nonce_prefix, U64.to_be_bytes(seg_idx))
  +aad = lch_segment_aad(enc_id, seg_idx, seg_count, pt_len, expected_kid)
  open_lch_segment.len_gate(Common.u64_eq(list_len_u64(record_bytes), expected_rec), expected_pt, record_bytes, iv, cek, aad)

def open_lch_segment(+desc: LchSegmentedDescriptor, +cek: +List<U32>, +seg_idx: U64.U64, +record_bytes: +List<U32>) -> Result<&2, &2, LchError, +List<U32>>:
  match desc:
    case LchSegmentedDescriptor{+enc_id, +pt_len, +seg_size, +seg_count, +ct_len, +nonce_prefix, +periods}:
      do Result<&2, &2, LchError, +List<U32>>:
        _ : Unit <- open_lch_segment.bytes_gate(Validated.bytes_ok(record_bytes))
        _ : Unit <- validate_lch_descriptor(LchSegmentedDescriptor{enc_id, pt_len, seg_size, seg_count, ct_len, nonce_prefix, periods})
        _ : Unit <- open_lch_segment.idx_gate(Common.u64_lt(seg_idx, seg_count))
        +expected_kid : +List<U32> <- find_period_key(periods, seg_idx)
        actual_kid : +List<U32> <- lch_key_id(cek)
        _ : Unit <- open_lch_segment.key_gate(bytes_eq(actual_kid, expected_kid))
        last_idx : U64.U64 <- lch_sub_checked(seg_count, U64.U64{1, 0})
        +expected_pt : U64.U64 <- lch_segment_pt_len(Common.u64_eq(seg_idx, last_idx), pt_len, seg_size, seg_count)
        expected_rec : U64.U64 <- lch_add_checked(expected_pt, U64.U64{16, 0})
        open_lch_segment.run(enc_id, pt_len, seg_count, nonce_prefix, expected_kid, seg_idx, expected_pt, expected_rec, record_bytes, cek)

# ------------------------------------------------------------------
# BRC-170 §§10.3–10.4 CEK key grants (raw and BRC-78)
# ------------------------------------------------------------------

def verify_raw_cek_grant.match(emb_ok: Bool, comm_ok: Bool, +cek: +List<U32>) -> Result<&2, &2, LchError, +List<U32>>:
  match emb_ok comm_ok:
    case False{} _: Fail{LchBadKeyGrantPayload{}}
    case True{} False{}: Fail{LchKeyCommitmentMismatch{}}
    case True{} True{}: Done{cek}

def verify_raw_cek_grant.split(sp: Maybe<(+List<U32> & +List<U32>)>, +expected_key_id: +List<U32>) -> Result<&2, &2, LchError, +List<U32>>:
  match sp:
    case None{}: Fail{LchBadKeyGrantPayload{}}
    case Some{(+emb_kid, +cek)}:
      do Result<&2, &2, LchError, +List<U32>>:
        derived_kid : +List<U32> <- lch_key_id(cek)
        verify_raw_cek_grant.match(bytes_eq(emb_kid, expected_key_id), bytes_eq(derived_kid, expected_key_id), cek)

def verify_raw_cek_grant.go(ok: Bool, +payload: +List<U32>, +expected_key_id: +List<U32>) -> Result<&2, &2, LchError, +List<U32>>:
  match ok:
    case False{}: Fail{LchBadKeyGrantPayload{}}
    case True{}: verify_raw_cek_grant.split(split_u32(payload, 32), expected_key_id)

def verify_raw_cek_grant(+payload: +List<U32>, +expected_key_id: +List<U32>) -> Result<&2, &2, LchError, +List<U32>>:
  verify_raw_cek_grant.go(Validated.bytes_ok(payload) && list_len_eq(payload, 64n) && Common.hash32_ok(expected_key_id), payload, expected_key_id)

def lch_brc78_version() -> +List<U32>:
  # BRC-170 §10.3: normative BRC-78 version bytes 42 42 10 33 only.
  [66, 66, 16, 51]

def open_brc78_cek_grant.dec(r: Result<&2, &2, Msg.MsgError, Msg.DecryptedEnvelope>, +expected_key_id: +List<U32>) -> Result<&2, &2, LchError, +List<U32>>:
  match r:
    case Fail{e}: Fail{LchSignatureFailed{e}}
    case Done{Msg.DecryptedEnvelope{_, pt}}: verify_raw_cek_grant(pt, expected_key_id)

def open_brc78_cek_grant.gates(ver_ok: Bool, sender_ok: Bool, subj_ok: Bool, env: Msg.EncryptedEnvelope, +expected_key_id: +List<U32>, +recipient_priv: +List<U32>) -> Result<&2, &2, LchError, +List<U32>>:
  match ver_ok sender_ok subj_ok:
    case False{} _ _: Fail{LchBadKeyGrantVersion{}}
    case True{} False{} _: Fail{LchKeyGrantSenderMismatch{}}
    case True{} True{} False{}: Fail{LchKeyGrantSubjectMismatch{}}
    case True{} True{} True{}: open_brc78_cek_grant.dec(Msg.decrypt_encrypted(env, recipient_priv), expected_key_id)

def open_brc78_cek_grant.parsed(parsed: Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, +expected_releaser: +List<U32>, +expected_subject: +List<U32>, +expected_key_id: +List<U32>, +recipient_priv: +List<U32>) -> Result<&2, &2, LchError, +List<U32>>:
  match parsed:
    case Fail{e}: Fail{LchSignatureFailed{e}}
    case Done{Msg.EncryptedEnvelope{+ver, +sender, +recipient, +kid, +ct}}:
      open_brc78_cek_grant.gates(bytes_eq(ver, lch_brc78_version()), bytes_eq(sender, expected_releaser), bytes_eq(recipient, expected_subject), Msg.EncryptedEnvelope{ver, sender, recipient, kid, ct}, expected_key_id, recipient_priv)

def open_brc78_cek_grant(+wire: +List<U32>, +expected_releaser: +List<U32>, +expected_subject: +List<U32>, +expected_key_id: +List<U32>, +recipient_priv: +List<U32>) -> Result<&2, &2, LchError, +List<U32>>:
  open_brc78_cek_grant.parsed(Msg.parse_encrypted(wire), expected_releaser, expected_subject, expected_key_id, recipient_priv)

# ------------------------------------------------------------------
# BRC-198 §§1–5 Overlay acquisition and covenant settlement packets
# ------------------------------------------------------------------

def brc198_packet_type_bytes(kind: Brc198SettlementKind) -> +List<U32>:
  match kind:
    case Brc198CovenantSettlement{}:
      # "lch-covenant-settlement"
      [108, 99, 104, 45, 99, 111, 118, 101, 110, 97, 110, 116, 45, 115, 101, 116, 116, 108, 101, 109, 101, 110, 116]
    case Brc198LookupSettlement{}:
      # "lch-lookup-settlement"
      [108, 99, 104, 45, 108, 111, 111, 107, 117, 112, 45, 115, 101, 116, 116, 108, 101, 109, 101, 110, 116]

def brc198_packet_preimage.go(ok: Bool, kind: Brc198SettlementKind, +jcs_body: +List<U32>) -> Result<&2, &2, LchError, +List<U32>>:
  match ok:
    case False{}: Fail{LchBadBytes{}}
    case True{}:
      # "BRC-OUTPUT/1/" || T || 0x00 || JCS(B)
      +prefix = List.append(&2, U32, [66, 82, 67, 45, 79, 85, 84, 80, 85, 84, 47, 49, 47],
        List.append(&2, U32, brc198_packet_type_bytes(kind), [0]))
      Done{List.append(&2, U32, prefix, jcs_body)}

def brc198_packet_preimage(kind: Brc198SettlementKind, +jcs_body: +List<U32>) -> Result<&2, &2, LchError, +List<U32>>:
  brc198_packet_preimage.go(Validated.bytes_ok(jcs_body), kind, jcs_body)

def verify_brc198_settlement_packet.go(key_ok: Bool, kind: Brc198SettlementKind, +jcs_body: +List<U32>, +sig_wire: +List<U32>, +expected_seller: +List<U32>) -> Result<&2, &2, LchError, VerifiedLchObject>:
  match key_ok:
    case False{}: Fail{LchSignerRoleMismatch{}}
    case True{}:
      do Result<&2, &2, LchError, VerifiedLchObject>:
        preimage : +List<U32> <- brc198_packet_preimage(kind, jcs_body)
        lch_verify_signed.parsed(Msg.parse_signed(sig_wire), preimage, expected_seller, True{}, Brc43.one_priv_bytes())

def verify_brc198_settlement_packet(kind: Brc198SettlementKind, +jcs_body: +List<U32>, +sig_wire: +List<U32>, +expected_seller: +List<U32>) -> Result<&2, &2, LchError, VerifiedLchObject>:
  verify_brc198_settlement_packet.go(Common.sec_compressed_ok(expected_seller), kind, jcs_body, sig_wire, expected_seller)

def lch_u64_max.go(le: Bool, +a: U64.U64, +b: U64.U64) -> U64.U64:
  match le:
    case True{}: b
    case False{}: a

def lch_u64_max(+a: U64.U64, +b: U64.U64) -> U64.U64:
  lch_u64_max.go(Common.u64_le(a, b), a, b)

def brc198_recovery_gate(ok: Bool) -> Result<&2, &2, LchError, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{LchRecoveryWindowTooShort{}}

# BRC-198 §5: recoveryUntil >= cutoff + max(86400, advertisedRecovery, offerRecovery)
def brc198_recovery_window_ok(+cutoff: U64.U64, +advertised_recovery: U64.U64, +offer_recovery: U64.U64, +recovery_until: U64.U64) -> Result<&2, &2, LchError, Unit>:
  do Result<&2, &2, LchError, Unit>:
    min_until : U64.U64 <- lch_add_checked(cutoff, lch_u64_max(U64.U64{86400, 0}, lch_u64_max(advertised_recovery, offer_recovery)))
    brc198_recovery_gate(Common.u64_le(min_until, recovery_until))

def brc198_binding_gate(ok: Bool) -> Result<&2, &2, LchError, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{LchSettlementBindingMismatch{}}

def verify_brc198_binding_coherence(+c: Brc198BindingClaim) -> Result<&2, &2, LchError, Unit>:
  match c:
    case Brc198BindingClaim{req_buyer, lic_subj, set_buyer, off_seller, set_seller, req_id, set_req_id, off_id, set_off_id, asset_id, set_asset_id, duty_uid, set_duty_uid, rel_dig, set_rel_dig, exp_sats, set_sats}:
      +buyer_ok = (Common.sec_compressed_ok(req_buyer) && bytes_eq(req_buyer, lic_subj) && bytes_eq(req_buyer, set_buyer))
      +seller_ok = (Common.sec_compressed_ok(off_seller) && bytes_eq(off_seller, set_seller))
      +ids_ok = (Common.hash32_ok(req_id) && bytes_eq(req_id, set_req_id) && Common.hash32_ok(off_id) && bytes_eq(off_id, set_off_id) && Common.hash32_ok(asset_id) && bytes_eq(asset_id, set_asset_id) && Common.hash32_ok(rel_dig) && bytes_eq(rel_dig, set_rel_dig))
      +duty_ok = String.eq(duty_uid, set_duty_uid)
      +sats_ok = Common.u64_eq(exp_sats, set_sats)
      brc198_binding_gate(buyer_ok && seller_ok && ids_ok && duty_ok && sats_ok)

# ==============================================================================
# BRC-190 Access Gates for Metanet Rooms
# Manifest digest/signature, exact decimal string arithmetic/comparison,
# deterministic 7-condition 3-state evaluation with third-party shortfall
# redaction, manifest strictness partial order & 1,008-block notice,
# bidirectional holding-key ECDSA verification, and Atomic BEEF burn checks.
# ==============================================================================

type GateError is Data:
  GateBadBytes{}
  GateInvalidDecimal{}
  GateManifestSignatureInvalid{}
  GateInvalidPublicKey{}
  GateNoticeTooShort{}
  GateOverflow{}
  GateHoldingIdentitySigInvalid{}
  GateHoldingConsentSigInvalid{}
  GateBurnInsufficient{}
  GateBurnSpendableScript{}
  GateBurnEvidenceFailed{error: Metadata.OutpointEvidenceError}

type GateAdmission is Data:
  GateAdmissionAccepted{}
  GateAdmissionRejected{}
  GateAdmissionIndeterminate{}

type GateCondition is Data:
  CondBan{}
  CondRenounce{}
  CondVouch{}
  CondQuorum{}
  CondToken{}
  CondTimelock{}
  CondFee{}

type ConditionEval is Data:
  EvalPass{}
  EvalFail{index: U32, shortfall: Maybe<&2, String>}
  EvalIndeterminate{index: U32}

type GateOutcome is Data:
  GateQualifies{}
  GateFails{}
  GateIndeterminate{}

type GateVerdict is Data:
  GateVerdict{outcome: GateOutcome, condition: Maybe<&2, GateCondition>, index: U32, shortfall: Maybe<&2, String>}

type GateMode is Data:
  ModeAny{}
  ModeAll{}

type GateSetRelation is Data:
  SetEqual{}
  SetSubset{}
  SetSuperset{}
  SetIncomparable{}

type DecimalNum is Data:
  DecimalNum{int_digits: +List<U32>, frac_digits: +List<U32>}

# ------------------------------------------------------------------
# BRC-190 §2.1 Exact non-negative decimal strings (zero floating point)
# ------------------------------------------------------------------

def dec_strip_leading_zero.pick(is_zero: Bool, +h: U32, t: +List<U32>, rest: +List<U32>) -> +List<U32>:
  match is_zero:
    case True{}: rest
    case False{}: h <> t

def dec_strip_leading_zeros(ds: +List<U32>) -> +List<U32>:
  match ds:
    case Nil{}: Nil{}
    case +h <> +t: dec_strip_leading_zero.pick(U32.is_eq(h, 0), h, t, dec_strip_leading_zeros(t))

def dec_strip_trailing_zeros(ds: +List<U32>) -> +List<U32>:
  List.reverse(&2, U32, dec_strip_leading_zeros(List.reverse(&2, U32, ds)))

def dec_normalize(d: DecimalNum) -> DecimalNum:
  match d:
    case DecimalNum{int_d, frac_d}:
      DecimalNum{dec_strip_leading_zeros(int_d), dec_strip_trailing_zeros(frac_d)}

type DecParseAcc is Data:
  DecParseAcc{seen_dot: Bool, int_rev: +List<U32>, frac_rev: +List<U32>, failed: Bool}

def dec_parse_digit(+c: U32) -> Bool:
  (U32.is_ge(c, 48) && U32.is_le(c, 57))

def dec_parse_step_char(is_dot: Bool, is_dig: Bool, +c: U32, seen_dot: Bool, int_rev: +List<U32>, frac_rev: +List<U32>) -> DecParseAcc:
  match is_dot is_dig seen_dot:
    case True{} _ False{}:
      match int_rev:
        case Nil{}: DecParseAcc{True{}, Nil{}, frac_rev, True{}}
        case h <> t: DecParseAcc{True{}, h <> t, frac_rev, False{}}
    case True{} _ True{}: DecParseAcc{True{}, int_rev, frac_rev, True{}}
    case False{} True{} False{}: DecParseAcc{False{}, (c - 48 : U32) <> int_rev, frac_rev, False{}}
    case False{} True{} True{}: DecParseAcc{True{}, int_rev, (c - 48 : U32) <> frac_rev, False{}}
    case False{} False{} _: DecParseAcc{seen_dot, int_rev, frac_rev, True{}}

def dec_parse_finish.frac(seen_dot: Bool, int_d: +List<U32>, frac_rev: +List<U32>) -> Result<&2, &2, GateError, DecimalNum>:
  match seen_dot frac_rev:
    case False{} _: Done{dec_normalize(DecimalNum{int_d, Nil{}})}
    case True{} Nil{}: Fail{GateInvalidDecimal{}}
    case True{} fh <> ft: Done{dec_normalize(DecimalNum{int_d, List.reverse(&2, U32, fh <> ft)})}

def dec_parse_finish.go(failed: Bool, int_rev: +List<U32>, seen_dot: Bool, frac_rev: +List<U32>) -> Result<&2, &2, GateError, DecimalNum>:
  match failed int_rev:
    case True{} _: Fail{GateInvalidDecimal{}}
    case False{} Nil{}: Fail{GateInvalidDecimal{}}
    case False{} ih <> it: dec_parse_finish.frac(seen_dot, List.reverse(&2, U32, ih <> it), frac_rev)

def dec_parse_finish(acc: DecParseAcc) -> Result<&2, &2, GateError, DecimalNum>:
  match acc:
    case DecParseAcc{seen_dot, int_rev, frac_rev, failed}:
      dec_parse_finish.go(failed, int_rev, seen_dot, frac_rev)

def dec_parse_go(s: String, acc: DecParseAcc) -> Result<&2, &2, GateError, DecimalNum>:
  match s acc:
    case SNil{} a: dec_parse_finish(a)
    case SCon{Chr{+c}, rest} DecParseAcc{seen_dot, int_rev, frac_rev, failed}:
      match failed:
        case True{}: Fail{GateInvalidDecimal{}}
        case False{}: dec_parse_go(rest, dec_parse_step_char(U32.is_eq(c, 46), dec_parse_digit(c), c, seen_dot, int_rev, frac_rev))

def parse_decimal(s: String) -> Result<&2, &2, GateError, DecimalNum>:
  dec_parse_go(s, DecParseAcc{False{}, Nil{}, Nil{}, False{}})

def dec_cmp_digits_step(lt: Bool, eq: Bool, rest: Cmp) -> Cmp:
  match lt eq:
    case True{} _: LT{}
    case False{} True{}: rest
    case False{} False{}: GT{}

def dec_cmp_digits(a: +List<U32>, b: +List<U32>) -> Cmp:
  match a b:
    case Nil{} Nil{}: EQ{}
    case Nil{} _: LT{}
    case _ Nil{}: GT{}
    case +x <> xt +y <> yt:
      dec_cmp_digits_step(U32.is_lt(x, y), U32.is_eq(x, y), dec_cmp_digits(xt, yt))

def dec_cmp_int_then_frac(c_int: Cmp, fa: +List<U32>, fb: +List<U32>) -> Cmp:
  match c_int:
    case LT{}: LT{}
    case GT{}: GT{}
    case EQ{}: dec_cmp_digits(fa, fb)

def dec_cmp_len.go(is_lt: Bool, is_eq: Bool, ia: +List<U32>, ib: +List<U32>, fa: +List<U32>, fb: +List<U32>) -> Cmp:
  match is_lt is_eq:
    case True{} _: LT{}
    case False{} False{}: GT{}
    case False{} True{}: dec_cmp_int_then_frac(dec_cmp_digits(ia, ib), fa, fb)

def dec_cmp_len(+la: Nat, +lb: Nat, ia: +List<U32>, ib: +List<U32>, fa: +List<U32>, fb: +List<U32>) -> Cmp:
  dec_cmp_len.go(Nat.is_lt(la, lb), Nat.is_eq(la, lb), ia, ib, fa, fb)

def cmp_decimal.norm(a: DecimalNum, b: DecimalNum) -> Cmp:
  match a b:
    case DecimalNum{+ia, +fa} DecimalNum{+ib, +fb}:
      dec_cmp_len(List.length(&2, U32, ia), List.length(&2, U32, ib), ia, ib, fa, fb)

def cmp_decimal(a: DecimalNum, b: DecimalNum) -> Cmp:
  cmp_decimal.norm(dec_normalize(a), dec_normalize(b))

def dec_cmp_is_ge(c: Cmp) -> Bool:
  match c:
    case LT{}: False{}
    case EQ{}: True{}
    case GT{}: True{}

def decimal_ge_str(held: String, required: String) -> Result<&2, &2, GateError, Bool>:
  do Result<&2, &2, GateError, Bool>:
    a : DecimalNum <- parse_decimal(held)
    b : DecimalNum <- parse_decimal(required)
    Done{dec_cmp_is_ge(cmp_decimal(a, b))}

def dec_pad_right(xs: +List<U32>, n: Nat) -> +List<U32>:
  List.append(&2, U32, xs, repeat_byte(n, 0))

def dec_digit_val.go(ge10: Bool, +s: U32) -> U32:
  match ge10:
    case True{}: (s - 10 : U32)
    case False{}: s

def dec_digit_val(+s: U32) -> U32:
  dec_digit_val.go(U32.is_ge(s, 10), s)

def dec_digit_carry.go(ge10: Bool) -> U32:
  match ge10:
    case True{}: 1
    case False{}: 0

def dec_digit_carry(+s: U32) -> U32:
  dec_digit_carry.go(U32.is_ge(s, 10))

def dec_add_rev_go(a: +List<U32>, b: +List<U32>, +carry: U32, acc: +List<U32>) -> (+List<U32> & U32):
  match a b:
    case Nil{} Nil{}: (acc, carry)
    case +x <> xt Nil{}:
      +s = (x + carry : U32)
      dec_add_rev_go(xt, Nil{}, dec_digit_carry(s), dec_digit_val(s) <> acc)
    case Nil{} +y <> yt:
      +s = (y + carry : U32)
      dec_add_rev_go(Nil{}, yt, dec_digit_carry(s), dec_digit_val(s) <> acc)
    case +x <> xt +y <> yt:
      +s = ((x + y : U32) + carry : U32)
      dec_add_rev_go(xt, yt, dec_digit_carry(s), dec_digit_val(s) <> acc)

def dec_push_carry(is_zero: Bool, +carry: U32, ds: +List<U32>) -> +List<U32>:
  match is_zero:
    case True{}: ds
    case False{}: carry <> ds

def dec_add_join_int(ipair: (+List<U32> & U32), fsum: +List<U32>) -> DecimalNum:
  match ipair:
    case (isum, +ic): dec_normalize(DecimalNum{dec_push_carry(U32.is_eq(ic, 0), ic, isum), fsum})

def dec_add_join_frac(fpair: (+List<U32> & U32), ia: +List<U32>, ib: +List<U32>) -> DecimalNum:
  match fpair:
    case (fsum, fc): dec_add_join_int(dec_add_rev_go(List.reverse(&2, U32, ia), List.reverse(&2, U32, ib), fc, Nil{}), fsum)

def dec_add_parts(fa2: +List<U32>, fb2: +List<U32>, ia: +List<U32>, ib: +List<U32>) -> DecimalNum:
  dec_add_join_frac(dec_add_rev_go(List.reverse(&2, U32, fa2), List.reverse(&2, U32, fb2), 0, Nil{}), ia, ib)

def dec_add_align(a_shorter: Bool, +la: Nat, +lb: Nat, ia: +List<U32>, fa: +List<U32>, ib: +List<U32>, fb: +List<U32>) -> DecimalNum:
  match a_shorter:
    case True{}: dec_add_parts(dec_pad_right(fa, Nat.sub(lb, la)), fb, ia, ib)
    case False{}: dec_add_parts(fa, dec_pad_right(fb, Nat.sub(la, lb)), ia, ib)

def decimal_add.norm(a: DecimalNum, b: DecimalNum) -> DecimalNum:
  match a b:
    case DecimalNum{ia, +fa} DecimalNum{ib, +fb}:
      +la = List.length(&2, U32, fa)
      +lb = List.length(&2, U32, fb)
      dec_add_align(Nat.is_lt(la, lb), la, lb, ia, fa, ib, fb)

def decimal_add(a: DecimalNum, b: DecimalNum) -> DecimalNum:
  decimal_add.norm(dec_normalize(a), dec_normalize(b))

def decimal_sum_ge_str(a_str: String, b_str: String, required: String) -> Result<&2, &2, GateError, Bool>:
  do Result<&2, &2, GateError, Bool>:
    a : DecimalNum <- parse_decimal(a_str)
    b : DecimalNum <- parse_decimal(b_str)
    req : DecimalNum <- parse_decimal(required)
    Done{dec_cmp_is_ge(cmp_decimal(decimal_add(a, b), req))}

# ------------------------------------------------------------------
# BRC-190 §§2.1, 2.3 Manifest digest, signature and admission
# ------------------------------------------------------------------

def gate_manifest_digest.go(ok: Bool, +canonical_bytes: +List<U32>) -> Result<&2, &2, GateError, +List<U32>>:
  match ok:
    case False{}: Fail{GateBadBytes{}}
    case True{}: Done{Hash.sha256(canonical_bytes)}

def gate_manifest_digest(+canonical_bytes: +List<U32>) -> Result<&2, &2, GateError, +List<U32>>:
  gate_manifest_digest.go(Validated.bytes_ok(canonical_bytes), canonical_bytes)

def verify_gate_manifest_sig.ecdsa(r: Result<&2, &2, Common.Diagnostic, Bool>, +digest: +List<U32>) -> Result<&2, &2, GateError, +List<U32>>:
  match r:
    case Done{True{}}: Done{digest}
    case _: Fail{GateManifestSignatureInvalid{}}

def verify_gate_manifest_sig.go(bytes_ok: Bool, key_ok: Bool, +canonical_bytes: +List<U32>, +der_sig: +List<U32>, +holder_pub: +List<U32>) -> Result<&2, &2, GateError, +List<U32>>:
  match bytes_ok key_ok:
    case False{} _: Fail{GateBadBytes{}}
    case True{} False{}: Fail{GateInvalidPublicKey{}}
    case True{} True{}:
      +digest = Hash.sha256(canonical_bytes)
      verify_gate_manifest_sig.ecdsa(Common.verify_der_ecdsa(digest, der_sig, holder_pub, True{}), digest)

def verify_gate_manifest_signature(+canonical_bytes: +List<U32>, +der_sig: +List<U32>, +holder_pub: +List<U32>) -> Result<&2, &2, GateError, +List<U32>>:
  verify_gate_manifest_sig.go(Validated.bytes_ok(canonical_bytes) && Validated.bytes_ok(der_sig), Common.sec_compressed_ok(holder_pub), canonical_bytes, der_sig, holder_pub)

def gate_manifest_admission.counter(ok: Bool) -> GateAdmission:
  match ok:
    case True{}: GateAdmissionAccepted{}
    case False{}: GateAdmissionRejected{}

def gate_manifest_admission.go(ver_ok: Bool, sig_valid: Bool, cap_ok: Bool, counter: U64.U64, prev_counter: Maybe<&2, U64.U64>) -> GateAdmission:
  match ver_ok sig_valid cap_ok:
    case False{} _ _: GateAdmissionIndeterminate{}
    case True{} False{} _: GateAdmissionIndeterminate{}
    case True{} True{} False{}: GateAdmissionRejected{}
    case True{} True{} True{}:
      match prev_counter:
        case None{}: GateAdmissionAccepted{}
        case Some{prev}: gate_manifest_admission.counter(Common.u64_lt(prev, counter))

# BRC-190 §§2.1, 2.3: unknown version or failed sig -> Indeterminate; >16 entries or non-increasing counter -> Rejected.
def gate_manifest_admission(+version: U32, counter: U64.U64, prev_counter: Maybe<&2, U64.U64>, +max_array_len: U32, sig_valid: Bool) -> GateAdmission:
  gate_manifest_admission.go(U32.is_eq(version, 1), sig_valid, U32.is_le(max_array_len, 16), counter, prev_counter)

# ------------------------------------------------------------------
# BRC-190 §§3.1, 3.3 Deterministic 7-condition order & third-party redaction
# Order: ban -> renounce -> vouch -> quorum -> token -> timelock -> fee
# ------------------------------------------------------------------

def redact_shortfall(for_self: Bool, sf: Maybe<&2, String>) -> Maybe<&2, String>:
  match for_self:
    case True{}: sf
    case False{}: None{}

def gate_eval_one(cond: GateCondition, ev: ConditionEval, for_self: Bool, rest: GateVerdict) -> GateVerdict:
  match ev:
    case EvalPass{}: rest
    case EvalFail{idx, sf}: GateVerdict{GateFails{}, Some{cond}, idx, redact_shortfall(for_self, sf)}
    case EvalIndeterminate{idx}: GateVerdict{GateIndeterminate{}, Some{cond}, idx, None{}}

def evaluate_gate_conditions(ban: ConditionEval, renounce: ConditionEval, vouch: ConditionEval, quorum: ConditionEval, token: ConditionEval, timelock: ConditionEval, fee: ConditionEval, +for_self: Bool) -> GateVerdict:
  +v_fee = gate_eval_one(CondFee{}, fee, for_self, GateVerdict{GateQualifies{}, None{}, 0, None{}})
  +v_tl = gate_eval_one(CondTimelock{}, timelock, for_self, v_fee)
  +v_tok = gate_eval_one(CondToken{}, token, for_self, v_tl)
  +v_quo = gate_eval_one(CondQuorum{}, quorum, for_self, v_tok)
  +v_vou = gate_eval_one(CondVouch{}, vouch, for_self, v_quo)
  +v_ren = gate_eval_one(CondRenounce{}, renounce, for_self, v_vou)
  gate_eval_one(CondBan{}, ban, for_self, v_ren)

# ------------------------------------------------------------------
# BRC-190 §§2.4–2.5 Manifest strictness partial order & 1,008-block notice
# ------------------------------------------------------------------

# Vouch admits on a match: under Any, shrinking is stricter; under All, growing is stricter.
def vouch_no_stricter(old_on: Bool, new_on: Bool, old_mode: GateMode, new_mode: GateMode, rel: GateSetRelation) -> Bool:
  match old_on new_on:
    case _ False{}: True{}
    case False{} True{}: False{}
    case True{} True{}:
      match old_mode new_mode rel:
        case ModeAny{} ModeAny{} SetEqual{}: True{}
        case ModeAny{} ModeAny{} SetSuperset{}: True{}
        case ModeAll{} ModeAll{} SetEqual{}: True{}
        case ModeAll{} ModeAll{} SetSubset{}: True{}
        case ModeAll{} ModeAny{} SetEqual{}: True{}
        case ModeAll{} ModeAny{} SetSuperset{}: True{}
        case _ _ _: False{}

# Renounce EXCLUDES on a match (opposite sign!): under Any, growing is stricter; under All, shrinking is stricter.
def renounce_no_stricter(old_on: Bool, new_on: Bool, old_mode: GateMode, new_mode: GateMode, rel: GateSetRelation) -> Bool:
  match old_on new_on:
    case _ False{}: True{}
    case False{} True{}: False{}
    case True{} True{}:
      match old_mode new_mode rel:
        case ModeAny{} ModeAny{} SetEqual{}: True{}
        case ModeAny{} ModeAny{} SetSubset{}: True{}
        case ModeAll{} ModeAll{} SetEqual{}: True{}
        case ModeAll{} ModeAll{} SetSuperset{}: True{}
        case ModeAny{} ModeAll{} SetEqual{}: True{}
        case ModeAny{} ModeAll{} SetSuperset{}: True{}
        case _ _ _: False{}

def gate_add_checked.go(r: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, GateError, U64.U64>:
  match r:
    case Done{v}: Done{v}
    case Fail{_}: Fail{GateOverflow{}}

def gate_notice_cmp(ok: Bool) -> Result<&2, &2, GateError, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{GateNoticeTooShort{}}

def gate_change_notice_ok.req(signed_at: U64.U64, effective_from: Maybe<&2, U64.U64>) -> Result<&2, &2, GateError, Unit>:
  match effective_from:
    case None{}: Fail{GateNoticeTooShort{}}
    case Some{eff}:
      do Result<&2, &2, GateError, Unit>:
        earliest : U64.U64 <- gate_add_checked.go(U64.add(signed_at, U64.U64{1008, 0}))
        gate_notice_cmp(Common.u64_le(earliest, eff))

def gate_change_notice_ok.pick(immediate_ok: Bool, signed_at: U64.U64, effective_from: Maybe<&2, U64.U64>) -> Result<&2, &2, GateError, Unit>:
  match immediate_ok:
    case True{}: Done{Unit{}}
    case False{}: gate_change_notice_ok.req(signed_at, effective_from)

# BRC-190 §2.4: any excluding/incomparable change or lowered ungateBurn needs effectiveFrom >= signedAt + 1008.
def gate_change_notice_ok(no_stricter: Bool, ungate_burn_lowered: Bool, signed_at: U64.U64, effective_from: Maybe<&2, U64.U64>) -> Result<&2, &2, GateError, Unit>:
  gate_change_notice_ok.pick(no_stricter && notb(ungate_burn_lowered), signed_at, effective_from)

# ------------------------------------------------------------------
# BRC-190 §4.1 Bidirectional holding-key declaration verification
# ------------------------------------------------------------------

def verify_holding_consent.ecdsa(r: Result<&2, &2, Common.Diagnostic, Bool>) -> Result<&2, &2, GateError, Unit>:
  match r:
    case Done{True{}}: Done{Unit{}}
    case _: Fail{GateHoldingConsentSigInvalid{}}

def verify_holding_id.ecdsa(r: Result<&2, &2, Common.Diagnostic, Bool>, +holding_pub: +List<U32>, +holding_stmt: +List<U32>, +sig_by_holding: +List<U32>) -> Result<&2, &2, GateError, Unit>:
  match r:
    case Done{True{}}: verify_holding_consent.ecdsa(Common.verify_der_ecdsa(Hash.sha256(holding_stmt), sig_by_holding, holding_pub, True{}))
    case _: Fail{GateHoldingIdentitySigInvalid{}}

def verify_holding_key_declaration.go(bytes_ok: Bool, keys_ok: Bool, +identity_pub: +List<U32>, +holding_pub: +List<U32>, +id_stmt: +List<U32>, +sig_by_id: +List<U32>, +holding_stmt: +List<U32>, +sig_by_holding: +List<U32>) -> Result<&2, &2, GateError, Unit>:
  match bytes_ok keys_ok:
    case False{} _: Fail{GateBadBytes{}}
    case True{} False{}: Fail{GateInvalidPublicKey{}}
    case True{} True{}:
      verify_holding_id.ecdsa(Common.verify_der_ecdsa(Hash.sha256(id_stmt), sig_by_id, identity_pub, True{}), holding_pub, holding_stmt, sig_by_holding)

def verify_holding_key_declaration(+identity_pub: +List<U32>, +holding_pub: +List<U32>, +id_stmt: +List<U32>, +sig_by_id: +List<U32>, +holding_stmt: +List<U32>, +sig_by_holding: +List<U32>) -> Result<&2, &2, GateError, Unit>:
  +bytes_ok = (Validated.bytes_ok(id_stmt) && Validated.bytes_ok(sig_by_id) && Validated.bytes_ok(holding_stmt) && Validated.bytes_ok(sig_by_holding))
  +keys_ok = (Common.sec_compressed_ok(identity_pub) && Common.sec_compressed_ok(holding_pub))
  verify_holding_key_declaration.go(bytes_ok, keys_ok, identity_pub, holding_pub, id_stmt, sig_by_id, holding_stmt, sig_by_holding)

# ------------------------------------------------------------------
# BRC-190 §2.4 Provably-unspendable ungating burn verification
# ------------------------------------------------------------------

def is_unspendable_after_false(rest: +List<U32>) -> Bool:
  match rest:
    case +op <> _: U32.is_eq(op, 106)
    case Nil{}: False{}

def is_unspendable_head(is_ret: Bool, is_false: Bool, rest: +List<U32>) -> Bool:
  match is_ret is_false:
    case True{} _: True{}
    case False{} True{}: is_unspendable_after_false(rest)
    case False{} False{}: False{}

# Provably unspendable: OP_RETURN (0x6a) or OP_FALSE OP_RETURN (0x00 0x6a).
def is_provably_unspendable_script.go(ok: Bool, script: +List<U32>) -> Bool:
  match ok script:
    case False{} _: False{}
    case True{} Nil{}: False{}
    case True{} +op <> rest: is_unspendable_head(U32.is_eq(op, 106), U32.is_eq(op, 0), rest)

def is_provably_unspendable_script(+script: +List<U32>) -> Bool:
  is_provably_unspendable_script.go(Validated.bytes_ok(script), script)

def verify_ungate_burn.script(ok: Bool, out: Metadata.VerifiedOutpoint) -> Result<&2, &2, GateError, Metadata.VerifiedOutpoint>:
  match ok:
    case True{}: Done{out}
    case False{}: Fail{GateBurnSpendableScript{}}

def verify_ungate_burn.ev(r: Result<&2, &2, Metadata.OutpointEvidenceError, Metadata.VerifiedOutpoint>) -> Result<&2, &2, GateError, Metadata.VerifiedOutpoint>:
  match r:
    case Fail{e}: Fail{GateBurnEvidenceFailed{e}}
    case Done{Metadata.VerifiedOutpoint{pt, sats, +script}}:
      verify_ungate_burn.script(is_provably_unspendable_script(script), Metadata.VerifiedOutpoint{pt, sats, script})

def verify_ungate_burn.amount(ok: Bool, point: Outpoint.Outpoint, +claimed_satoshis: U64.U64, +atomic_beef: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, GateError, Metadata.VerifiedOutpoint>:
  match ok:
    case False{}: Fail{GateBurnInsufficient{}}
    case True{}: verify_ungate_burn.ev(Metadata.verify_outpoint_evidence(Metadata.OutpointClaim{point, claimed_satoshis, None{}}, atomic_beef, view, policy))

def verify_ungate_burn(point: Outpoint.Outpoint, +claimed_satoshis: U64.U64, +required_burn: U64.U64, +atomic_beef: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, GateError, Metadata.VerifiedOutpoint>:
  verify_ungate_burn.amount(Common.u64_le(required_burn, claimed_satoshis), point, claimed_satoshis, atomic_beef, view, policy)