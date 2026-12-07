import Base
import ../primitives/bytes.bend as Bytes
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import ../primitives/hash.bend as Hash
import ../protocols/common.bend as Common

# ==============================================================================
# BRC-79/197/226/254 token market records (bsv-plan-cat-token-markets)
# Signing, chain evidence, settlement are explicit typed dependencies.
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
# Token exchange offer
# ------------------------------------------------------------------

type ExchangeOffer is Data:
  ExchangeOffer{
    offer_id: +List<U32>,
    asset_id: +List<U32>,
    price: U64.U64,
    seller_cert_hash: +List<U32>,
    buyer_cert_hash: +List<U32>
  }

def exchange_offer_valid(+o: ExchangeOffer) -> Bool:
  match o:
    case ExchangeOffer{offer_id, asset_id, price, seller_cert_hash, buyer_cert_hash}:
      +o_ok = hash32(offer_id)
      +a_ok = list_nonempty(asset_id)
      +p_ok = notb(U64.is_zero(price))
      +s_ok = hash32(seller_cert_hash)
      +b_ok = hash32(buyer_cert_hash)
      +distinct = notb(bytes_eq(seller_cert_hash, buyer_cert_hash))
      (o_ok && a_ok && p_ok && s_ok && b_ok && distinct)

# ------------------------------------------------------------------
# Accumulating offer
# ------------------------------------------------------------------

type AccumulatingOffer is Data:
  AccumulatingOffer{
    offer_id: +List<U32>,
    asset_id: +List<U32>,
    accumulated_amount: U64.U64,
    target_amount: U64.U64,
    participant_count: U64.U64
  }

def accumulating_le_go(c: Cmp) -> Bool:
  match c:
    case GT{}: False{}
    case _: True{}

def accumulating_le(+a: U64.U64, +b: U64.U64) -> Bool:
  accumulating_le_go(U64.cmp_u64(a, b))
def accumulating_offer_valid(+o: AccumulatingOffer) -> Bool:
  match o:
    case AccumulatingOffer{offer_id, asset_id, accumulated_amount, target_amount, participant_count}:
      +o_ok = hash32(offer_id)
      +a_ok = list_nonempty(asset_id)
      +t_ok = notb(U64.is_zero(target_amount))
      # accumulated <= target
      +le = accumulating_le(accumulated_amount, target_amount)
      (o_ok && a_ok && t_ok && le)


# ------------------------------------------------------------------
# Royalty listing
# ------------------------------------------------------------------

type RoyaltyListing is Data:
  RoyaltyListing{
    listing_id: +List<U32>,
    asset_id: +List<U32>,
    royalty_rate_bps: U32,
    beneficiary_hash: +List<U32>
  }

def royalty_listing_valid(+l: RoyaltyListing) -> Bool:
  match l:
    case RoyaltyListing{listing_id, asset_id, royalty_rate_bps, beneficiary_hash}:
      +l_ok = hash32(listing_id)
      +a_ok = list_nonempty(asset_id)
      +r_ok = U32.is_lt(royalty_rate_bps, 10001)  # <= 10000 bps
      +b_ok = hash32(beneficiary_hash)
      (l_ok && a_ok && r_ok && b_ok)

# ------------------------------------------------------------------
# Real ECDSA Order / Settlement & Checked U64 Conservation
# (bsv-plan-proto-identity-markets-real — zero Bool-gate shims)
# ------------------------------------------------------------------

type MarketSignOutcome is Data:
  MarketSignUnavailable{why: String}
  MarketSignValid{}
  MarketSignInvalid{why: String}

type MarketSettleOutcome is Data:
  MarketSettleUnavailable{why: String}
  MarketSettleValid{}
  MarketSettleInvalid{why: String}

def u64_to_le8(v: U64.U64) -> +List<U32>:
  match v:
    case U64.U64{+lo, +hi}:
      [
        U32.and(lo, 255), U32.and(U32.shrn(lo, 8n), 255), U32.and(U32.shrn(lo, 16n), 255), U32.and(U32.shrn(lo, 24n), 255),
        U32.and(hi, 255), U32.and(U32.shrn(hi, 8n), 255), U32.and(U32.shrn(hi, 16n), 255), U32.and(U32.shrn(hi, 24n), 255)
      ]

def offer_digest(+o: ExchangeOffer) -> +List<U32>:
  match o:
    case ExchangeOffer{oid, aid, price, sh, bh}:
      Hash.sha256(
        List.append(&2, U32, oid,
          List.append(&2, U32, aid,
            List.append(&2, U32, u64_to_le8(price),
              List.append(&2, U32, sh, bh)))))

def verify_signed_exchange_offer.ecdsa(r: Result<&2, &2, Common.Diagnostic, Bool>) -> MarketSignOutcome:
  match r:
    case Done{True{}}:
      MarketSignValid{}
    case _:
      MarketSignInvalid{"exchange offer ECDSA signature verification failed"}

def verify_signed_exchange_offer.gate(ok: Bool, +o: ExchangeOffer, +seller_pub: +List<U32>, +seller_sig_der: +List<U32>) -> MarketSignOutcome:
  match ok:
    case False{}:
      MarketSignInvalid{"invalid exchange offer, asset bytes, or seller public key"}
    case True{}:
      verify_signed_exchange_offer.ecdsa(Common.verify_der_ecdsa(offer_digest(o), seller_sig_der, seller_pub, False{}))

def verify_signed_exchange_offer(+o: ExchangeOffer, +seller_pub: +List<U32>, +seller_sig_der: +List<U32>) -> MarketSignOutcome:
  match o:
    case ExchangeOffer{oid, +aid, price, sh, bh}:
      +ok = exchange_offer_valid(ExchangeOffer{oid, aid, price, sh, bh}) && Common.bytes_ok(aid) && Common.bytes_ok(seller_sig_der) && Common.sec_pubkey_ok(seller_pub)
      verify_signed_exchange_offer.gate(ok, ExchangeOffer{oid, aid, price, sh, bh}, seller_pub, seller_sig_der)

def sum_u64_checked.step(acc: Result<&2, &2, Common.Diagnostic, U64.U64>, x: U64.U64) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match acc:
    case Fail{e}: Fail{e}
    case Done{s}: Common.u64_add_checked(s, x)

def sum_u64_checked(xs: +List<U64.U64>, acc: Result<&2, &2, Common.Diagnostic, U64.U64>) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match xs:
    case Nil{}: acc
    case Con{h, t}: sum_u64_checked(t, sum_u64_checked.step(acc, h))

def verify_market_settlement.amounts_ok(ok: Bool) -> MarketSettleOutcome:
  match ok:
    case True{}:
      MarketSettleValid{}
    case False{}:
      MarketSettleInvalid{"U64 token conservation or offer price threshold failed"}

def verify_market_settlement.amounts(rin: Result<&2, &2, Common.Diagnostic, U64.U64>, rout: Result<&2, &2, Common.Diagnostic, U64.U64>, +price: U64.U64) -> MarketSettleOutcome:
  match rin rout:
    case Done{+sin} Done{+sout}:
      verify_market_settlement.amounts_ok(Common.u64_eq(sin, sout) && Common.u64_le(price, sout))
    case _ _:
      MarketSettleInvalid{"U64 settlement amount overflow"}

def verify_market_settlement.sigs(rs: Result<&2, &2, Common.Diagnostic, Bool>, rb: Result<&2, &2, Common.Diagnostic, Bool>, +in_amts: +List<U64.U64>, +out_amts: +List<U64.U64>, +price: U64.U64) -> MarketSettleOutcome:
  match rs rb:
    case Done{True{}} Done{True{}}:
      verify_market_settlement.amounts(
        sum_u64_checked(in_amts, Done{U64.U64{0, 0}}),
        sum_u64_checked(out_amts, Done{U64.U64{0, 0}}),
        price)
    case _ _:
      MarketSettleInvalid{"seller or buyer settlement ECDSA signature invalid"}

def verify_market_settlement.gate(ok: Bool, +o: ExchangeOffer, +price: U64.U64, +seller_pub: +List<U32>, +seller_sig: +List<U32>, +buyer_pub: +List<U32>, +buyer_sig: +List<U32>, +in_amts: +List<U64.U64>, +out_amts: +List<U64.U64>) -> MarketSettleOutcome:
  match ok:
    case False{}:
      MarketSettleInvalid{"invalid settlement offer, outpoint, keys, or signatures"}
    case True{}:
      +d = offer_digest(o)
      verify_market_settlement.sigs(
        Common.verify_der_ecdsa(d, seller_sig, seller_pub, False{}),
        Common.verify_der_ecdsa(d, buyer_sig, buyer_pub, False{}),
        in_amts, out_amts, price)

def verify_market_settlement(+o: ExchangeOffer, +seller_pub: +List<U32>, +seller_sig: +List<U32>,
    +buyer_pub: +List<U32>, +buyer_sig: +List<U32>, +in_amts: +List<U64.U64>, +out_amts: +List<U64.U64>,
    +settlement_txid: +List<U32>, +settlement_vout: U32) -> MarketSettleOutcome:
  match o:
    case ExchangeOffer{oid, +aid, +price, sh, bh}:
      +ok = exchange_offer_valid(ExchangeOffer{oid, aid, price, sh, bh}) && Common.bytes_ok(aid) && Common.outpoint_ok(settlement_txid, settlement_vout) && Common.sec_pubkey_ok(seller_pub) && Common.sec_pubkey_ok(buyer_pub) && Common.bytes_ok(seller_sig) && Common.bytes_ok(buyer_sig)
      verify_market_settlement.gate(ok, ExchangeOffer{oid, aid, price, sh, bh}, price, seller_pub, seller_sig, buyer_pub, buyer_sig, in_amts, out_amts)

def verify_accumulating_contribution.sig(rs: Result<&2, &2, Common.Diagnostic, Bool>, +next: AccumulatingOffer) -> Result<&2, &2, Common.Diagnostic, AccumulatingOffer>:
  match rs:
    case Fail{e}: Fail{e}
    case Done{True{}}: Done{next}
    case Done{False{}}: Fail{Common.Invalid{"contributor ECDSA signature invalid"}}

def verify_accumulating_contribution.le(ok: Bool, +oid: +List<U32>, +aid: +List<U32>, +nsum: U64.U64, +target: U64.U64, +ncnt: U64.U64, +delta: U64.U64, +pub: +List<U32>, +sig: +List<U32>) -> Result<&2, &2, Common.Diagnostic, AccumulatingOffer>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"accumulated contribution exceeds target_amount"}}
    case True{}:
      +dig = Hash.sha256(List.append(&2, U32, oid, List.append(&2, U32, aid, u64_to_le8(delta))))
      verify_accumulating_contribution.sig(Common.verify_der_ecdsa(dig, sig, pub, False{}), AccumulatingOffer{oid, aid, nsum, target, ncnt})

def verify_accumulating_contribution.sum(rsum: Result<&2, &2, Common.Diagnostic, U64.U64>, rcnt: Result<&2, &2, Common.Diagnostic, U64.U64>,
    +oid: +List<U32>, +aid: +List<U32>, +target: U64.U64, +delta: U64.U64, +pub: +List<U32>, +sig: +List<U32>) -> Result<&2, &2, Common.Diagnostic, AccumulatingOffer>:
  match rsum rcnt:
    case Done{+nsum} Done{+ncnt}:
      verify_accumulating_contribution.le(Common.u64_le(nsum, target), oid, aid, nsum, target, ncnt, delta, pub, sig)
    case _ _:
      Fail{Common.Invalid{"u64 overflow in accumulating contribution"}}

def verify_accumulating_contribution.gate(ok: Bool, +o: AccumulatingOffer, +delta: U64.U64, +pub: +List<U32>, +sig: +List<U32>) -> Result<&2, &2, Common.Diagnostic, AccumulatingOffer>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"invalid accumulating offer, zero delta, or contributor key"}}
    case True{}:
      match o:
        case AccumulatingOffer{oid, aid, acc, target, cnt}:
          verify_accumulating_contribution.sum(
            Common.u64_add_checked(acc, delta),
            Common.u64_add_checked(cnt, U64.U64{1, 0}),
            oid, aid, target, delta, pub, sig)

def verify_accumulating_contribution(+o: AccumulatingOffer, +delta: U64.U64, +contributor_pub: +List<U32>, +sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, AccumulatingOffer>:
  match o:
    case AccumulatingOffer{oid, +aid, acc, target, cnt}:
      +ok = accumulating_offer_valid(AccumulatingOffer{oid, aid, acc, target, cnt}) && Common.bytes_ok(aid) && notb(U64.is_zero(delta)) && Common.sec_pubkey_ok(contributor_pub) && Common.bytes_ok(sig_der)
      verify_accumulating_contribution.gate(ok, AccumulatingOffer{oid, aid, acc, target, cnt}, delta, contributor_pub, sig_der)

# ------------------------------------------------------------------
# Samples
# ------------------------------------------------------------------

def sample_exchange_valid() -> ExchangeOffer:
  ExchangeOffer{sample32(1), [65], U64.U64{10, 0}, sample32(2), sample32(3)}

def sample_exchange_invalid() -> ExchangeOffer:
  ExchangeOffer{sample32(1), [65], U64.U64{10, 0}, sample32(2), sample32(2)}  # same hashes

def sample_accumulating_valid() -> AccumulatingOffer:
  AccumulatingOffer{sample32(4), [65], U64.U64{5, 0}, U64.U64{10, 0}, U64.U64{2, 0}}

def sample_accumulating_invalid() -> AccumulatingOffer:
  AccumulatingOffer{sample32(4), [65], U64.U64{15, 0}, U64.U64{10, 0}, U64.U64{2, 0}}

def sample_royalty_valid() -> RoyaltyListing:
  RoyaltyListing{sample32(5), [65], 500, sample32(6)}

def sample_royalty_invalid() -> RoyaltyListing:
  RoyaltyListing{sample32(5), [65], 10001, sample32(6)}

def market_sign_name(o: MarketSignOutcome) -> String:
  match o:
    case MarketSignUnavailable{_}: "MarketSignUnavailable"
    case MarketSignValid{}: "MarketSignValid"
    case MarketSignInvalid{_}: "MarketSignInvalid"

def market_settle_name(o: MarketSettleOutcome) -> String:
  match o:
    case MarketSettleUnavailable{_}: "MarketSettleUnavailable"
    case MarketSettleValid{}: "MarketSettleValid"
    case MarketSettleInvalid{_}: "MarketSettleInvalid"