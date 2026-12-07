import Base
import ../primitives/bytes.bend as Bytes
import ../primitives/hash.bend as Hash
import ../crypto/brc43_contract.bend as Brc43
import ../crypto/scalar256.bend as Scalar
import ../script/templates.bend as Templates
import ../transactions/outpoint.bend as Outpoint
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as Package
import ./outpoint_metadata.bend as Metadata
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import ../protocols/common.bend as Common

# ==============================================================================
# BRC-210 / BRC-227 / BRC-300 onboarding records (bsv-plan-cat-onboarding)
# Signer/issuer authorization and sponsor settlement are explicit typed
# dependencies (unavailable by default).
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
# BRC-210 Derived collectible record
# ------------------------------------------------------------------

type ConfidenceClass is Data:
  Settled{}
  Provisional{}
  Unsettled{}

type DerivedCollectible is Data:
  DerivedCollectible{
    score_id: +List<U32>,
    height: U64.U64,
    lineage_id: +List<U32>,
    confidence: ConfidenceClass
  }

def derived_collectible_valid(+c: DerivedCollectible) -> Bool:
  match c:
    case DerivedCollectible{score_id, height, lineage_id, confidence}:
      +s = hash32(score_id)
      +l = hash32(lineage_id)
      +h = notb(U64.is_zero(height))
      (s && l && h)

# BRC-210 §§2.5–3.1 derived types, score digest, band resolution, ceilings and confidence

type CollectibleTypeKind is Data:
  CollectibleScoreType{}
  CollectibleMarkType{}

type CollectibleError is Data:
  CollectibleInvalidScoreBytes{}
  CollectibleInvalidDigest{}
  CollectibleDigestMismatch{}
  CollectibleBadBands{}
  CollectibleCeilingExceeded{}
  CollectibleBadDivisor{}

type EpistemicConfidence is Data:
  EpSettled{}
  EpProbable{}
  EpWitnessed{}
  EpEstimated{}
  EpAsserted{}

def collectible_type_label(kind: CollectibleTypeKind) -> +List<U32>:
  match kind:
    case CollectibleScoreType{}:
      # "derived collectibles score v1"
      [100, 101, 114, 105, 118, 101, 100, 32, 99, 111, 108, 108, 101, 99, 116, 105, 98, 108, 101, 115, 32, 115, 99, 111, 114, 101, 32, 118, 49]
    case CollectibleMarkType{}:
      # "derived collectibles mark v1"
      [100, 101, 114, 105, 118, 101, 100, 32, 99, 111, 108, 108, 101, 99, 116, 105, 98, 108, 101, 115, 32, 109, 97, 114, 107, 32, 118, 49]

def collectible_type_digest(kind: CollectibleTypeKind) -> +List<U32>:
  Hash.sha256(collectible_type_label(kind))

def verify_score_digest.cmp(eq: Bool, +digest: +List<U32>) -> Result<&2, &2, CollectibleError, +List<U32>>:
  match eq:
    case True{}: Done{digest}
    case False{}: Fail{CollectibleDigestMismatch{}}

def verify_score_digest.go(bytes_ok: Bool, digest_ok: Bool, +canonical_bytes: +List<U32>, +expected: +List<U32>) -> Result<&2, &2, CollectibleError, +List<U32>>:
  match bytes_ok digest_ok:
    case False{} _: Fail{CollectibleInvalidScoreBytes{}}
    case True{} False{}: Fail{CollectibleInvalidDigest{}}
    case True{} True{}:
      +computed = Hash.sha256(canonical_bytes)
      verify_score_digest.cmp(bytes_eq(computed, expected), computed)

def verify_score_digest(+canonical_bytes: +List<U32>, +expected: +List<U32>) -> Result<&2, &2, CollectibleError, +List<U32>>:
  verify_score_digest.go(Validated.bytes_ok(canonical_bytes), Common.hash32_ok(expected), canonical_bytes, expected)

def u64_list_len(+xs: +List<U64.U64>) -> U32:
  match xs:
    case Nil{}: 0
    case _ <> t: (1 + u64_list_len(t) : U32)

def bands_strictly_ascending.go(+xs: +List<U64.U64>, +prev: U64.U64, ok: Bool) -> Bool:
  match xs:
    case Nil{}: ok
    case +h <> t:
      bands_strictly_ascending.go(t, h, ok && Common.u64_lt(prev, h))

def bands_strictly_ascending(+xs: +List<U64.U64>) -> Bool:
  match xs:
    case Nil{}: True{}
    case +h <> t: bands_strictly_ascending.go(t, h, True{})

def count_bands_reached.inc(le: Bool, +acc: U32) -> U32:
  match le:
    case True{}: (acc + 1 : U32)
    case False{}: acc

def count_bands_reached(+value: U64.U64, +bands: +List<U64.U64>, +acc: U32) -> U32:
  match bands:
    case Nil{}: acc
    case +h <> t:
      count_bands_reached(value, t, count_bands_reached.inc(Common.u64_le(h, value), acc))

def resolve_band_index.go(ceil_ok: Bool, shape_ok: Bool, +value: U64.U64, +bands: +List<U64.U64>) -> Result<&2, &2, CollectibleError, U32>:
  match ceil_ok shape_ok:
    case False{} _: Fail{CollectibleCeilingExceeded{}}
    case True{} False{}: Fail{CollectibleBadBands{}}
    case True{} True{}: Done{count_bands_reached(value, bands, 0)}

# BRC-210 §2.6: bands of length k selects among k + 1 entries; ceiling is 16 entries.
def resolve_band_index(+value: U64.U64, +bands: +List<U64.U64>, +entry_count: U32) -> Result<&2, &2, CollectibleError, U32>:
  +k = u64_list_len(bands)
  +ceil_ok = (U32.is_le(k, 16) && U32.is_le(entry_count, 16))
  +shape_ok = (U32.is_eq(entry_count, (k + 1 : U32)) && bands_strictly_ascending(bands))
  resolve_band_index.go(ceil_ok, shape_ok, value, bands)

type RepeatState is Data:
  RepeatState{next: U64.U64, done: Bool, acc: U32}

def repeat_advance(r: Result<&2, &2, U64.AmountError, U64.U64>, +acc: U32) -> RepeatState:
  match r:
    case Fail{_}: RepeatState{U64.U64{0, 0}, True{}, (acc + 1 : U32)}
    case Done{next2}: RepeatState{next2, False{}, (acc + 1 : U32)}

def repeat_step_one(cont: Bool, +divisor: U64.U64, +next: U64.U64, +acc: U32) -> RepeatState:
  match cont:
    case False{}: RepeatState{next, True{}, acc}
    case True{}: repeat_advance(U64.add(next, divisor), acc)

def repeat_count_go(fuel: Nat, +bound: U32, +value: U64.U64, +divisor: U64.U64, st: RepeatState) -> U32:
  match fuel st:
    case 0n RepeatState{_, _, acc}: acc
    case 1n+p RepeatState{+next, +done, +acc}:
      +cont = (notb(done) && U32.is_lt(acc, bound) && Common.u64_le(next, value))
      repeat_count_go(p, bound, value, divisor, repeat_step_one(cont, divisor, next, acc))

def resolve_repeat_count.go(div_ok: Bool, bound_ok: Bool, +value: U64.U64, +divisor: U64.U64, +bound: U32) -> Result<&2, &2, CollectibleError, U32>:
  match div_ok bound_ok:
    case False{} _: Fail{CollectibleBadDivisor{}}
    case True{} False{}: Fail{CollectibleCeilingExceeded{}}
    case True{} True{}: Done{repeat_count_go(64n, bound, value, divisor, RepeatState{divisor, False{}, 0})}

# BRC-210 §2.6: repeat count is min(value / divisor, bound), with bound <= 64 and divisor > 0.
def resolve_repeat_count(+value: U64.U64, +divisor: U64.U64, +bound: U32) -> Result<&2, &2, CollectibleError, U32>:
  resolve_repeat_count.go(notb(U64.is_zero(divisor)), U32.is_le(bound, 64), value, divisor, bound)

# BRC-210 §2.6 ceilings: <= 16 layers, <= 32 mark slots, <= 1 MiB asset, <= 8 MiB total.
def score_ceilings_ok(+layers: U32, +mark_slots: U32, +max_asset: U64.U64, +total_assets: U64.U64) -> Bool:
  +l_ok = U32.is_le(layers, 16)
  +m_ok = U32.is_le(mark_slots, 32)
  +a_ok = Common.u64_le(max_asset, U64.U64{1048576, 0})
  +t_ok = Common.u64_le(total_assets, U64.U64{8388608, 0})
  +ord_ok = Common.u64_le(max_asset, total_assets)
  (l_ok && m_ok && a_ok && t_ok && ord_ok)

def confidence_rank(c: EpistemicConfidence) -> U32:
  match c:
    case EpSettled{}: 0
    case EpProbable{}: 1
    case EpWitnessed{}: 2
    case EpEstimated{}: 3
    case EpAsserted{}: 4

def confidence_pick(a_weaker: Bool, +a: EpistemicConfidence, +b: EpistemicConfidence) -> EpistemicConfidence:
  match a_weaker:
    case True{}: a
    case False{}: b

# BRC-210 §3.1 rule 1: a derived value takes the weakest class of its inputs.
def confidence_join(+a: EpistemicConfidence, +b: EpistemicConfidence) -> EpistemicConfidence:
  confidence_pick(U32.is_ge(confidence_rank(a), confidence_rank(b)), a, b)

def confidence_from_depth.go(settled: Bool) -> EpistemicConfidence:
  match settled:
    case True{}: EpSettled{}
    case False{}: EpProbable{}

# BRC-210 §3.1: settlementDepth is 100 blocks.
def confidence_from_depth(+confirmations: U64.U64) -> EpistemicConfidence:
  confidence_from_depth.go(Common.u64_le(U64.U64{100, 0}, confirmations))

# ------------------------------------------------------------------
# BRC-227 Claimable voucher record
# ------------------------------------------------------------------

type ClaimStatus is Data:
  Unclaimed{}
  Claimed{}
  Redeemed{}

type ClaimableVoucher is Data:
  ClaimableVoucher{
    voucher_id: +List<U32>,
    publisher_key_hash: +List<U32>,
    index: U64.U64,
    claim_status: ClaimStatus,
    recipient_key_hash: +List<U32>
  }

def voucher_index_ok(index: U64.U64) -> Bool:
  match index:
    case U64.U64{_, hi}: U32.is_eq(hi, 0)

def claimable_voucher_valid(+v: ClaimableVoucher) -> Bool:
  match v:
    case ClaimableVoucher{voucher_id, publisher_key_hash, index, claim_status, recipient_key_hash}:
      +vid = hash32(voucher_id)
      +pk = hash32(publisher_key_hash)
      +idx = voucher_index_ok(index)
      +rk = hash32(recipient_key_hash)
      (vid && pk && idx && rk)

type VoucherError is Data:
  InvalidVoucherCollection{}
  InvalidVoucherPublisherScalar{}
  InvalidVoucherDerivedScalar{}
  InvalidVoucherPublicKey{}
  VoucherCostOverflow{}
  VoucherUnderfunded{}
  VoucherEvidenceFailed{error: Metadata.OutpointEvidenceError}

type VoucherClaimCosts is Data:
  VoucherClaimCosts{network_fee: U64.U64, bond: U64.U64, covenant_fees: U64.U64}

# BRC-227 §2 treats the digest itself as a private key. An invalid scalar
# has no WIF or P2PKH output. Reject it without reducing or rehashing.
def voucher_digest_checked(parsed: Maybe<Scalar.Scalar256>, +digest: +List<U32>) -> Result<&2, &2, VoucherError, +List<U32>>:
  match parsed:
    case Some{_}: Done{digest}
    case None{}: Fail{InvalidVoucherDerivedScalar{}}

def voucher_digest(+digest: +List<U32>) -> Result<&2, &2, VoucherError, +List<U32>>:
  voucher_digest_checked(Scalar.secret_from_bytes(digest), digest)

def voucher_inputs(collection_ok: Bool, publisher_ok: Maybe<Scalar.Scalar256>, +publisher: +List<U32>, +collection: +List<U32>, index: U32) -> Result<&2, &2, VoucherError, +List<U32>>:
  match collection_ok publisher_ok:
    case False{} _: Fail{InvalidVoucherCollection{}}
    case True{} None{}: Fail{InvalidVoucherPublisherScalar{}}
    case True{} Some{_}:
      voucher_digest(Hash.sha256(List.append(&2, U32, publisher,
        List.append(&2, U32, collection, Hash.put_u32_le(index)))))

# Returns bearer secret bytes to the publisher's trusted wallet.
def derive_voucher_key(+publisher: +List<U32>, +collection: +List<U32>, index: U32) -> Result<&2, &2, VoucherError, +List<U32>>:
  voucher_inputs(Common.hash32_ok(collection), Scalar.secret_from_bytes(publisher), publisher, collection, index)

def voucher_public_key_result(result: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, VoucherError, +List<U32>>:
  match result:
    case Done{key}: Done{key}
    case Fail{_}: Fail{InvalidVoucherDerivedScalar{}}

def voucher_public_key(secret: +List<U32>) -> Result<&2, &2, VoucherError, +List<U32>>:
  voucher_public_key_result(Brc43.counterparty_sec_bytes(secret, Brc43.Self{}))

def voucher_lock_checked(ok: Bool, +public_key: +List<U32>) -> Result<&2, &2, VoucherError, +List<U32>>:
  match ok:
    case True{}: Done{Templates.p2pkh_lock_bytes(Templates.P2pkhLock{Templates.Hash160{Hash.hash160(public_key)}})}
    case False{}: Fail{InvalidVoucherPublicKey{}}

def voucher_lock(+public_key: +List<U32>) -> Result<&2, &2, VoucherError, +List<U32>>:
  voucher_lock_checked(Common.sec_compressed_ok(public_key), public_key)

def voucher_cost_checked(sum: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, VoucherError, U64.U64>:
  match sum:
    case Done{total}: Done{total}
    case Fail{_}: Fail{VoucherCostOverflow{}}

def voucher_total_cost(costs: VoucherClaimCosts) -> Result<&2, &2, VoucherError, U64.U64>:
  match costs:
    case VoucherClaimCosts{network_fee, bond, covenant_fees}:
      do Result<&2, &2, VoucherError, U64.U64>:
        subtotal : U64.U64 <- voucher_cost_checked(U64.add(network_fee, bond))
        voucher_cost_checked(U64.add(subtotal, covenant_fees))

def voucher_evidence_result(result: Result<&2, &2, Metadata.OutpointEvidenceError, Metadata.VerifiedOutpoint>) -> Result<&2, &2, VoucherError, Metadata.VerifiedOutpoint>:
  match result:
    case Done{outpoint}: Done{outpoint}
    case Fail{error}: Fail{VoucherEvidenceFailed{error}}

def voucher_funding_amount(ok: Bool) -> Result<&2, &2, VoucherError, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{VoucherUnderfunded{}}

# Verify the issued output under the expected voucher public key. The wallet
# provides claim costs and chain policy, and separately checks spendability.
def verify_voucher_funding(point: Outpoint.Outpoint, +satoshis: U64.U64, +public_key: +List<U32>, costs: VoucherClaimCosts, bytes: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, VoucherError, Metadata.VerifiedOutpoint>:
  do Result<&2, &2, VoucherError, Metadata.VerifiedOutpoint>:
    minimum : U64.U64 <- voucher_total_cost(costs)
    _ : Unit <- voucher_funding_amount(Common.u64_le(minimum, satoshis))
    lock : +List<U32> <- voucher_lock(public_key)
    voucher_evidence_result(Metadata.verify_outpoint_evidence(Metadata.OutpointClaim{point, satoshis, Some{lock}}, bytes, view, policy))

# ------------------------------------------------------------------
# BRC-300 Sponsored onboarding / wallet choice record
# ------------------------------------------------------------------

type SponsoredCampaign is Data:
  SponsoredCampaign{
    campaign_id: +List<U32>,
    wallet_vendor_id: +List<U32>,
    commitment_hash: +List<U32>,
    bounty_voucher_ref: +List<U32>,
    sealed_bid_ok: Bool
  }

def sponsored_campaign_valid(+c: SponsoredCampaign) -> Bool:
  match c:
    case SponsoredCampaign{campaign_id, wallet_vendor_id, commitment_hash, bounty_voucher_ref, sealed_bid_ok}:
      +cid = hash32(campaign_id)
      +vid = (list_nonempty(wallet_vendor_id) && Validated.bytes_ok(wallet_vendor_id))
      +ch = hash32(commitment_hash)
      +bv = hash32(bounty_voucher_ref)
      (cid && vid && ch && bv && sealed_bid_ok)

# BRC-300 §§3–8 commitments, BRC-3/42/52 signatures, derived types and bounds

type OnboardingChoiceError is Data:
  ChoiceInvalidSponsorScalar{}
  ChoiceInvalidCampaignRef{}
  ChoiceInvalidSalt{}
  ChoiceInvalidCommitment{}
  ChoiceCommitmentMismatch{}
  ChoiceInvalidSignerKey{}
  ChoiceInvalidKeyId{}
  ChoiceInvalidSignature{}
  ChoiceInvalidMessageBytes{}
  ChoiceInvalidBounds{}
  ChoiceOverflow{}
  ChoiceDerivationFailed{}

type OnboardingTypeKind is Data:
  ChoiceOfferType{}
  ChoiceReceiptType{}
  ChoiceCampaignType{}
  ChoiceSettlementType{}

type ChoiceSignedRole is Data:
  ChoiceCampaignRole{}
  ChoiceOfferRole{}
  ChoiceSettlementRole{}
  ChoiceClaimRole{auction_id: String}
  ChoiceRetentionRole{auction_id: String}
  ChoiceReceiptRole{serial_b64: String}

def put_u64_be(n: U64.U64) -> +List<U32>:
  match n:
    case U64.U64{lo, hi}:
      List.append(&2, U32, Hash.put_u32_be(hi), Hash.put_u32_be(lo))

def choice_salt_tag() -> +List<U32>:
  # "wallet choice salt" (18 ASCII bytes, BRC-300 §4.5)
  [119, 97, 108, 108, 101, 116, 32, 99, 104, 111, 105, 99, 101, 32, 115, 97, 108, 116]

def choice_type_label(kind: OnboardingTypeKind) -> +List<U32>:
  match kind:
    case ChoiceOfferType{}:
      # "wallet choice offer v1"
      [119, 97, 108, 108, 101, 116, 32, 99, 104, 111, 105, 99, 101, 32, 111, 102, 102, 101, 114, 32, 118, 49]
    case ChoiceReceiptType{}:
      # "wallet choice receipt v1"
      [119, 97, 108, 108, 101, 116, 32, 99, 104, 111, 105, 99, 101, 32, 114, 101, 99, 101, 105, 112, 116, 32, 118, 49]
    case ChoiceCampaignType{}:
      # "wallet choice campaign v1"
      [119, 97, 108, 108, 101, 116, 32, 99, 104, 111, 105, 99, 101, 32, 99, 97, 109, 112, 97, 105, 103, 110, 32, 118, 49]
    case ChoiceSettlementType{}:
      # "wallet choice settlement v1"
      [119, 97, 108, 108, 101, 116, 32, 99, 104, 111, 105, 99, 101, 32, 115, 101, 116, 116, 108, 101, 109, 101, 110, 116, 32, 118, 49]

def choice_type_digest(kind: OnboardingTypeKind) -> +List<U32>:
  Hash.sha256(choice_type_label(kind))

def derive_bounty_salt.go(ref_ok: Bool, key_ok: Maybe<Scalar.Scalar256>, +sponsor_priv: +List<U32>, +campaign_ref: +List<U32>, index: U32) -> Result<&2, &2, OnboardingChoiceError, +List<U32>>:
  match ref_ok key_ok:
    case False{} _: Fail{ChoiceInvalidCampaignRef{}}
    case True{} None{}: Fail{ChoiceInvalidSponsorScalar{}}
    case True{} Some{_}:
      Done{Hash.sha256(List.append(&2, U32, choice_salt_tag(),
        List.append(&2, U32, sponsor_priv,
          List.append(&2, U32, campaign_ref, Hash.put_u32_le(index)))))}

# BRC-300 §4.5: SHA-256("wallet choice salt" || sponsorPrivKey || campaignRef || uint32LE(i))
def derive_bounty_salt(+sponsor_priv: +List<U32>, +campaign_ref: +List<U32>, index: U32) -> Result<&2, &2, OnboardingChoiceError, +List<U32>>:
  derive_bounty_salt.go(Common.hash32_ok(campaign_ref), Scalar.secret_from_bytes(sponsor_priv), sponsor_priv, campaign_ref, index)

def compute_bounty_commitment.go(salt_ok: Bool, bounty_sats: U64.U64, +salt: +List<U32>) -> Result<&2, &2, OnboardingChoiceError, +List<U32>>:
  match salt_ok:
    case False{}: Fail{ChoiceInvalidSalt{}}
    case True{}: Done{Hash.sha256(List.append(&2, U32, put_u64_be(bounty_sats), salt))}

# BRC-300 §4.5: SHA-256(uint64BE(bountySats) || salt_i)
def compute_bounty_commitment(bounty_sats: U64.U64, +salt: +List<U32>) -> Result<&2, &2, OnboardingChoiceError, +List<U32>>:
  compute_bounty_commitment.go(Common.hash32_ok(salt), bounty_sats, salt)

def derive_bounty_commitment(+sponsor_priv: +List<U32>, +campaign_ref: +List<U32>, index: U32, bounty_sats: U64.U64) -> Result<&2, &2, OnboardingChoiceError, +List<U32>>:
  do Result<&2, &2, OnboardingChoiceError, +List<U32>>:
    salt : +List<U32> <- derive_bounty_salt(sponsor_priv, campaign_ref, index)
    compute_bounty_commitment(bounty_sats, salt)

def verify_bounty_opening.cmp(eq: Bool) -> Result<&2, &2, OnboardingChoiceError, Unit>:
  match eq:
    case True{}: Done{Unit{}}
    case False{}: Fail{ChoiceCommitmentMismatch{}}

def verify_bounty_opening.go(comm_ok: Bool, bounty_sats: U64.U64, +salt: +List<U32>, +commitment: +List<U32>) -> Result<&2, &2, OnboardingChoiceError, Unit>:
  match comm_ok:
    case False{}: Fail{ChoiceInvalidCommitment{}}
    case True{}:
      do Result<&2, &2, OnboardingChoiceError, Unit>:
        computed : +List<U32> <- compute_bounty_commitment(bounty_sats, salt)
        verify_bounty_opening.cmp(bytes_eq(computed, commitment))

def verify_bounty_opening(bounty_sats: U64.U64, +salt: +List<U32>, +commitment: +List<U32>) -> Result<&2, &2, OnboardingChoiceError, Unit>:
  verify_bounty_opening.go(Common.hash32_ok(commitment), bounty_sats, salt, commitment)

def str_nonempty(+s: String) -> Bool:
  match s:
    case SNil{}: False{}
    case SCon{_, _}: True{}

def choice_build_invoice.key(pname: Brc43.ProtocolName, r: Result<&2, &2, Common.Diagnostic, Common.KeyId>) -> Result<&2, &2, OnboardingChoiceError, Brc43.Invoice43>:
  match r:
    case Fail{_}: Fail{ChoiceInvalidKeyId{}}
    case Done{kid}: Done{Brc43.Invoice43{Brc43.Level2{}, pname, kid}}

def choice_build_invoice.utf8(pname: Brc43.ProtocolName, r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, OnboardingChoiceError, Brc43.Invoice43>:
  match r:
    case Fail{_}: Fail{ChoiceInvalidKeyId{}}
    case Done{bytes}: choice_build_invoice.key(pname, Common.key_id_or_invalid(bytes))

def choice_build_invoice.proto(r: Result<&2, &2, Common.Diagnostic, Brc43.ProtocolName>, key_str: String) -> Result<&2, &2, OnboardingChoiceError, Brc43.Invoice43>:
  match r:
    case Fail{_}: Fail{ChoiceDerivationFailed{}}
    case Done{pname}: choice_build_invoice.utf8(pname, Common.utf8_encode(Brc43.codepoints(key_str)))

def choice_build_invoice(proto_name: String, key_str: String) -> Result<&2, &2, OnboardingChoiceError, Brc43.Invoice43>:
  choice_build_invoice.proto(Brc43.make_protocol_name(proto_name), key_str)

def choice_role_invoice.prefixed(nonempty: Bool, proto_name: String, prefix: String, suffix: String) -> Result<&2, &2, OnboardingChoiceError, Brc43.Invoice43>:
  match nonempty:
    case False{}: Fail{ChoiceInvalidKeyId{}}
    case True{}: choice_build_invoice(proto_name, prefix ++ suffix)

def choice_role_invoice(role: ChoiceSignedRole) -> Result<&2, &2, OnboardingChoiceError, Brc43.Invoice43>:
  match role:
    case ChoiceCampaignRole{}:
      choice_build_invoice("wallet choice", "campaign")
    case ChoiceOfferRole{}:
      choice_build_invoice("wallet choice", "offer")
    case ChoiceSettlementRole{}:
      choice_build_invoice("wallet choice", "settlement")
    case ChoiceClaimRole{+auction_id}:
      choice_role_invoice.prefixed(str_nonempty(auction_id), "wallet choice", "claim ", auction_id)
    case ChoiceRetentionRole{+auction_id}:
      choice_role_invoice.prefixed(str_nonempty(auction_id), "wallet choice", "retention ", auction_id)
    case ChoiceReceiptRole{+serial_b64}:
      choice_role_invoice.prefixed(str_nonempty(serial_b64), "certificate signature", "ed3Kq2moHEFDShm3hzFmq0UmD8x2j+jh896zXBToz3o= ", serial_b64)

def choice_derive_result(r: Result<&2, &2, Common.Diagnostic, Brc43.DerivationResult>) -> Result<&2, &2, OnboardingChoiceError, +List<U32>>:
  match r:
    case Done{Brc43.ChildPublic{sec}}: Done{sec}
    case _: Fail{ChoiceDerivationFailed{}}

def choice_derive_signing_key.go(pub_ok: Bool, +signer_pub: +List<U32>, role: ChoiceSignedRole) -> Result<&2, &2, OnboardingChoiceError, +List<U32>>:
  match pub_ok:
    case False{}: Fail{ChoiceInvalidSignerKey{}}
    case True{}:
      do Result<&2, &2, OnboardingChoiceError, +List<U32>>:
        inv : Brc43.Invoice43 <- choice_role_invoice(role)
        choice_derive_result(Brc43.derive_child(Brc43.one_priv_bytes(), inv, Brc43.Explicit{signer_pub}, Brc43.Public{}))

# BRC-300 §§4.3, 4.4, 4.7, 6.2, 6.3, 7.5: counterparty=anyone (priv=1) BRC-42 derivation.
def choice_derive_signing_key(+signer_pub: +List<U32>, role: ChoiceSignedRole) -> Result<&2, &2, OnboardingChoiceError, +List<U32>>:
  choice_derive_signing_key.go(Common.sec_compressed_ok(signer_pub), signer_pub, role)

def choice_verify_ecdsa_result(r: Result<&2, &2, Common.Diagnostic, Bool>, +signing_pub: +List<U32>) -> Result<&2, &2, OnboardingChoiceError, +List<U32>>:
  match r:
    case Done{True{}}: Done{signing_pub}
    case _: Fail{ChoiceInvalidSignature{}}

def verify_choice_signature.go(msg_ok: Bool, sig_ok: Bool, +signer_pub: +List<U32>, role: ChoiceSignedRole, +payload_bytes: +List<U32>, +der_sig: +List<U32>) -> Result<&2, &2, OnboardingChoiceError, +List<U32>>:
  match msg_ok sig_ok:
    case False{} _: Fail{ChoiceInvalidMessageBytes{}}
    case True{} False{}: Fail{ChoiceInvalidSignature{}}
    case True{} True{}:
      do Result<&2, &2, OnboardingChoiceError, +List<U32>>:
        +signing_pub : +List<U32> <- choice_derive_signing_key(signer_pub, role)
        choice_verify_ecdsa_result(Common.verify_der_ecdsa(Hash.sha256(payload_bytes), der_sig, signing_pub, True{}), signing_pub)

# Verifies a BRC-300 BRC-3/BRC-42/BRC-52 signature over exact canonical bytes; returns derived signing key.
def verify_choice_signature(+signer_pub: +List<U32>, role: ChoiceSignedRole, +payload_bytes: +List<U32>, +der_sig: +List<U32>) -> Result<&2, &2, OnboardingChoiceError, +List<U32>>:
  verify_choice_signature.go(Validated.bytes_ok(payload_bytes), Validated.bytes_ok(der_sig), signer_pub, role, payload_bytes, der_sig)

def choice_bounds_gate(ok: Bool) -> Result<&2, &2, OnboardingChoiceError, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{ChoiceInvalidBounds{}}

def choice_add_checked.go(r: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, OnboardingChoiceError, U64.U64>:
  match r:
    case Done{sum}: Done{sum}
    case Fail{_}: Fail{ChoiceOverflow{}}

def choice_add_checked(a: U64.U64, b: U64.U64) -> Result<&2, &2, OnboardingChoiceError, U64.U64>:
  choice_add_checked.go(U64.add(a, b))

def choice_retention_ok.go(is_zero: Bool, +retention_blocks: U64.U64) -> Bool:
  match is_zero:
    case True{}: True{}
    case False{}: Common.u64_le(U64.U64{1008, 0}, retention_blocks)

def choice_retention_ok(+site_share_sats: U64.U64, +retention_blocks: U64.U64) -> Bool:
  choice_retention_ok.go(U64.is_zero(site_share_sats), retention_blocks)

def choice_campaign_bounds_check(+bounty_sats: U64.U64, +site_share_sats: U64.U64, +bounty_total_sats: U64.U64, +placement_total_sats: U64.U64, +min_placement: U64.U64, +maturity_blocks: U64.U64, +retention_blocks: U64.U64, +start_height: U64.U64, +end_height: U64.U64) -> Result<&2, &2, OnboardingChoiceError, Unit>:
  +share_ok = Common.u64_le(site_share_sats, bounty_sats)
  +bounty_budget_ok = Common.u64_le(bounty_sats, bounty_total_sats)
  +place_budget_ok = Common.u64_le(min_placement, placement_total_sats)
  +mat_ok = Common.u64_le(U64.U64{6, 0}, maturity_blocks)
  +ret_ok = choice_retention_ok(site_share_sats, retention_blocks)
  +win_ok = Common.u64_lt(start_height, end_height)
  choice_bounds_gate(share_ok && bounty_budget_ok && place_budget_ok && mat_ok && ret_ok && win_ok)

# BRC-300 §4.3 & §7.5.4 campaign bounds.
def choice_campaign_bounds_ok(+bounty_sats: U64.U64, +max_bid_sats: U64.U64, +site_share_sats: U64.U64, +bounty_total_sats: U64.U64, +placement_total_sats: U64.U64, +maturity_blocks: U64.U64, +retention_blocks: U64.U64, +start_height: U64.U64, +end_height: U64.U64) -> Result<&2, &2, OnboardingChoiceError, Unit>:
  do Result<&2, &2, OnboardingChoiceError, Unit>:
    min_placement : U64.U64 <- choice_add_checked(max_bid_sats, site_share_sats)
    choice_campaign_bounds_check(bounty_sats, site_share_sats, bounty_total_sats, placement_total_sats, min_placement, maturity_blocks, retention_blocks, start_height, end_height)

# BRC-300 §§4.4.6–4.4.7: requestHeight <= expiresHeight <= requestHeight + 144.
def choice_offer_expiry_ok(+request_height: U64.U64, +expires_height: U64.U64) -> Result<&2, &2, OnboardingChoiceError, Unit>:
  do Result<&2, &2, OnboardingChoiceError, Unit>:
    cap : U64.U64 <- choice_add_checked(request_height, U64.U64{144, 0})
    choice_bounds_gate(Common.u64_le(request_height, expires_height) && Common.u64_le(expires_height, cap))

def u64_max.go(le: Bool, +a: U64.U64, +b: U64.U64) -> U64.U64:
  match le:
    case True{}: b
    case False{}: a

def u64_max(+a: U64.U64, +b: U64.U64) -> U64.U64:
  u64_max.go(Common.u64_le(a, b), a, b)

# BRC-300 §8.4.1: publishHeight >= auctionHeight + max(maturityBlocks, 144).
def choice_opening_delay_ok(+auction_height: U64.U64, +maturity_blocks: U64.U64, +publish_height: U64.U64) -> Result<&2, &2, OnboardingChoiceError, Unit>:
  do Result<&2, &2, OnboardingChoiceError, Unit>:
    earliest : U64.U64 <- choice_add_checked(auction_height, u64_max(maturity_blocks, U64.U64{144, 0}))
    choice_bounds_gate(Common.u64_le(earliest, publish_height))

# BRC-300 §§3.1, 3.4.1: at least 2 chooser slots, at most floor(n/2) sponsored.
def choice_chooser_slots_ok(+chooser_slots: U32, +sponsored_slots: U32) -> Bool:
  (U32.is_ge(chooser_slots, 2) && U32.is_le(sponsored_slots, (chooser_slots / 2 : U32)))

# ------------------------------------------------------------------
# Explicit dependency outcomes
# ------------------------------------------------------------------

type SignerAuthOutcome is Data:
  SignerAuthUnavailable{why: String}
  SignerAuthValid{}
  SignerAuthInvalid{why: String}

def signer_auth() -> SignerAuthOutcome:
  SignerAuthUnavailable{"signer authorization backend not wired"}

type SponsorSettleOutcome is Data:
  SponsorSettleUnavailable{why: String}
  SponsorSettleValid{}
  SponsorSettleInvalid{why: String}

def sponsor_settle() -> SponsorSettleOutcome:
  SponsorSettleUnavailable{"sponsor settlement backend not wired"}

# ------------------------------------------------------------------
# Sample records
# ------------------------------------------------------------------

def sample_derived_valid() -> DerivedCollectible:
  DerivedCollectible{sample32(1), U64.U64{100, 0}, sample32(2), Settled{}}

def sample_derived_invalid() -> DerivedCollectible:
  DerivedCollectible{sample32(1), U64.U64{0, 0}, sample32(2), Settled{}}

def sample_voucher_valid() -> ClaimableVoucher:
  ClaimableVoucher{sample32(3), sample32(4), U64.U64{0, 0}, Unclaimed{}, sample32(5)}

def sample_voucher_invalid() -> ClaimableVoucher:
  ClaimableVoucher{sample32(3), sample32(4), U64.U64{0, 1}, Unclaimed{}, sample32(5)}

def sample_campaign_valid() -> SponsoredCampaign:
  SponsoredCampaign{sample32(6), [1, 2], sample32(7), sample32(8), True{}}

def sample_campaign_invalid() -> SponsoredCampaign:
  SponsoredCampaign{sample32(6), [1, 2], sample32(7), sample32(8), False{}}

def signer_auth_name(o: SignerAuthOutcome) -> String:
  match o:
    case SignerAuthUnavailable{_}: "SignerAuthUnavailable"
    case SignerAuthValid{}: "SignerAuthValid"
    case SignerAuthInvalid{_}: "SignerAuthInvalid"

def sponsor_settle_name(o: SponsorSettleOutcome) -> String:
  match o:
    case SponsorSettleUnavailable{_}: "SponsorSettleUnavailable"
    case SponsorSettleValid{}: "SponsorSettleValid"
    case SponsorSettleInvalid{_}: "SponsorSettleInvalid"