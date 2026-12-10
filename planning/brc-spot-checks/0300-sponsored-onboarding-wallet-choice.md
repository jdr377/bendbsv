# BRC-300: Sponsored Onboarding and Wallet Choice — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/apps/0300.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `8309b468faf7c0713b5f88c80e11789171d8d95e5376979a502f5acbd4d96e39`)
- **Normative dependencies read:** BRC-227 vouchers (pre-funding dep),
  BRC-137 fallbacks (chooser deficit path), BRC-52 receipt certifier.
- **Bend modules reviewed:** sponsored slice of
  `pkgs/protocols/onboarding.bend` (`SponsoredCampaign :352-372`,
  salt/bounds `:409-610` per research). Blended 210/227/300 module.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded contract slice: salt/roles/bounds/slot-fairness modeled partly quantified; auction-house/chooser/settlement/predicate adapters, no fixture evidence in clause**).

## 1. What the BRC requires

Connect control connect-vocabulary MUST NOT Sign in/Log in/Sign up/Register/
Create account (97–101). Chooser ≥2 wallets ≥2 vendors MUST say so offer
137 fallbacks if fewer MUST NOT pad (197–201). ≤floor(n/2) sponsored slots
remainder catalog interleaved one/sponsor (244–249). Offer MUST NOT carry
bountySats/maxBidSats/siteShareSats/budget/rank closed schema house ≤sponsored
slots no overflow (433–441). Commitment batch salt_i=SHA256("wallet choice
salt"‖sponsorPriv‖campaignRef‖u32LE(i)), commitment_i=SHA256(u64BE(bounty)‖
salt_i) (451–456); tag MUST NOT omitted (458–460). Ranking bountySats only;
maxBid/siteShare MUST NOT influence; siteShare≤bounty; budgets ≥bounty /
maxBid+siteShare (385–390). Predicates client-side only discarded→catalog never
another offer (573–580). Pending (auctionId,chosen,height,task) expire ≤144
blocks (661–665); receipt certifier==manifest metanet.connect.certifier
(685–690). Bounty MUST pre-funded BRC-227 vouchers commitment i = voucher i
same slot (756–768). No opening before max(maturityBlocks,144); losers never
published (867–869).

## 2. Bend implementation map

| Requirement | Bend disposition (`onboarding.bend`) | Notes |
|---|---|---|
| Campaign record | `SponsoredCampaign`+valid hash32 fields+sealed_bid_ok (`:352-372`) | Shape |
| Salt/commitment §4.5 | Salt tag/type labels, derive_bounty_salt/compute_bounty_commitment exact (`:409-456`) | Real crypto slice |
| Role invoices | campaign/offer/settlement/claim<auctionId>/retention<auctionId>/receipt serial cp anyone priv1 (`:502-532`); verify_choice_signature (`:539-550`) | Derivation/sig-check present |
| Bounds/slots | siteShare≤bounty, maturity≥6, retention≥1008 if share≠0, offer expiry≤request+144, opening delay, chooser slots ≥2 ∧ ≤floor(n/2) (`:570-610`) | Exact predicates |
| Connect vocabulary/chooser UI/catalog/interleave | **Absent** host UI duties (no rendering records) | §97–249 presentation missing |
| Auction house (offers schema/no-overflow, ranking execution, predicates BAP/52 eval, discarded→catalog) | **Absent:** signer+settlement ports Unavailable (`:621-630`) | House behavior host-side |
| Manifest fetch/catalog/250ms deadline/receipt issuance/voucher funding | Absent adapters | Settlement host-side |
| Pending receipt pairing | Record fields only; certifier==manifest equality caller-supplied | Composition missing |

## 3. Correctness argument

Crypto/bounds equalities exact: salt/commitment preimages byte-constructed
per §4.5, role-invoice derivations (anyone/priv1), bound conjunctions
checked U64, slot fairness predicate (≥2 and ≤floor(n/2) — quantified ∀s
with 1 slot). Market honesty properties (no bid influence, loser-opening
secrecy, discarded-never-other-offer, pre-funding=commitment pairing) are
sequencing/host duties Bend predicates cannot prove.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed campaign/roles/bounds records | No auction/UI types |
| Vectors | **No fixture evidence cited in clause** (law-only) despite compiled onboarding suite existing for sibling slices; §4.3–8.4 bounds/commitment App.A.2/sig lanes unclaimed | Recorded, not re-run here |
| General proof | Closed campaign ok/reject (`LAWS.bend:10615-10619`) + quantified chooser-slots ∀s (`:10627-10629`: 1-slot always false) | One ∀ pocket |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `300/sponsored-onboarding-chooser-and-confidence`
(`delivered-bounded`; assumption chooser UI + settlement broadcast host)
accurate. Coverage disposition still `planned` vs claim — tracker lag noted.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Auction/chooser absent** (main bound, §2): manifest fetch, catalog resolution, deadline, predicate evaluation w/ attestations, receipt issuance, voucher funding, settlement broadcast — all host adapters/ports Unavailable.
2. Evidence binding (§4): bind onboarding compiled lanes for salt/bounds/sig slices.
3. Host: sponsor site integration, wallet chooser UI, auction house service.

## 6. Verdict

**Delivered-bounded contract slice.** Real cryptographic/bounds core
(§4.5 salt, roles, bounds, slot fairness) modeled and partly quantified;
auction-house behaviour, chooser UI, settlement and predicate evaluation
adapter duties with no fixture evidence in capability record.

## 7. Suggested follow-ups (separate tasks, not done here)

- Bind onboarding suite lanes for §4.5/bounds under clause 300.
- Implement auction-house adapter (offers/ranking/openings) if sponsored flow required.
