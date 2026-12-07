import { createHash } from 'node:crypto'

const sha256 = bytes => createHash('sha256').update(bytes).digest()
const fromHex = s => Buffer.from(s, 'hex')
const toHex = bytes => Buffer.from(bytes).toString('hex')
const toB64 = bytes => Buffer.from(bytes).toString('base64')

export function choiceAndCollectibleCases(bend, { list, items, u64 }) {
  function unwrap(result, extract) {
    if (result.$ === 'Done') return extract(result.value)
    const tags = []
    for (let error = result.error; error; error = error.error) tags.push(error.$)
    return tags.slice(0, 4).join('/')
  }
  const bytesHex = xs => toHex(items(xs))
  const bytesB64 = xs => toB64(items(xs))

  // Pinned BRC-300 Appendix A test vectors (ReferenceRepos/BRCs/apps/0300.md).
  const housePub = fromHex('037a990df4c7a1181b4a6e3b6690b67a260003cf42e9c59fc4e9524a15b4820589')
  const sitePub = fromHex('0332e410993b28f260394397d8487307a57af00f5c1e96f79844837dcf375cd640')
  const newcomerPub = fromHex('030968f1ab174a293edd298402fe70f2b6a8a4345c4018af0e5df36c1e278d97cd')

  const sponsorPriv1 = fromHex('c0ffee00112233445566778899aabbccddeeff00112233445566778899aabbcc')
  const campaignRef1 = fromHex('81c3d1d52d38fcb148c4aabef688f43ddc3039b701e18afdf5f9d540e7c6b1ba')
  const salt1_0 = '3c422c2f054d9e9a2ac262dd3c4a07a73be2ad0ba6da766a4c8f2561f5dd5fde'
  const comm1_0 = 'e13a43f9a5c5d90a63947e66a8bd4a8159de40580dde2bb0e65b64e22429060d'
  const salt1_1 = '3579b770cb29f7cee5d018a7ca63662376611e852b23869d5b9b099e22de2b87'
  const comm1_1 = '9ebf244a4da8df05f726bde2b344fcb4028c1b08273b225b32c9081f26a6120e'
  const voucherKey1_0 = '89c101d51d76e5915bdd5920455bc400cdda6751ec577d4bd25ac0cb37c1eeb1'

  const sponsorPriv2 = fromHex('0badc0de00112233445566778899aabbccddeeff00112233445566778899aabb')
  const campaignRef2 = fromHex('c77b1238c50c87a1b199d198dd1d9709ab2a64f68ea6de90d6740c7ba7fb9e8c')
  const salt2_0 = 'b34e64c9c1977fea02ce402e11b01109a1b61a87ea12417ae955310cf48c4aa0'
  const comm2_0 = '14c8c9a850de3b9bf16e7c9f7d0ec6d22ce7da673acffbaec471f77957d70f82'

  const negComm = 'f5bd5bd52d243cd38759c27c649c698e5ecbc7701ffa6c1749f8622a2c07199d'

  const auctionId = 'qGLkBXQRMiGq9WxrFxaURDYkGf6cOHxlwEjAgF5AqeI='
  const offerCanonical = Buffer.from(
    '{"auctionId":"qGLkBXQRMiGq9WxrFxaURDYkGf6cOHxlwEjAgF5AqeI=","bountyCommitment":"e13a43f9a5c5d90a63947e66a8bd4a8159de40580dde2bb0e65b64e22429060d","claim":"https://nexus.example/.well-known/metanet-connect/claim","commitmentIndex":0,"expiresHeight":892150,"house":"037a990df4c7a1181b4a6e3b6690b67a260003cf42e9c59fc4e9524a15b4820589","maturityBlocks":144,"predicate":{"all":[{"platform":["android","ios"]}]},"protocol":"metanet-connect-offer","slot":0,"sponsor":"0211ba1385b18c724b776ae387a26b5e0539458f242c45eba01842bee87929419f","vendorKey":"0211ba1385b18c724b776ae387a26b5e0539458f242c45eba01842bee87929419f","version":1,"walletName":"Nexus"}',
    'utf8'
  )
  const offerTampered = Buffer.from(offerCanonical.toString('utf8').replace('"maturityBlocks":144', '"maturityBlocks":6'), 'utf8')
  const offerSig = fromHex('3045022100d2f3c42662eb85348af7b439924849f194c7754d53086074de4f9ac5a66f31fc02203406da2b3b7f6282ce4be185932d9652876c7b10567faa83ed0a64545d6d449b')
  const offerSigningPub = '03b8139854a576984347d7fc0c1c664275e058b2b75a3b4ede631b9b3ad3996744'

  const receiptSerial = 'vCKFPWfZoKsVflfUTzy3VvgTwe8tN8fu5us5XN9bou0='
  const receiptPreimage = fromHex(
    '79ddcaab69a81c41434a19b7873166ab45260fcc768fe8e1f3deb35c14e8cf7abc22853d67d9a0ab157e57d44f3cb756f813c1ef2d37c7eee6eb395cdf5ba2ed030968f1ab174a293edd298402fe70f2b6a8a4345c4018af0e5df36c1e278d97cd0332e410993b28f260394397d8487307a57af00f5c1e96f79844837dcf375cd64070b4346626d0132bb9076ae908534cbad5fbfed245c25b2031bd1dfc1886333700050961756374696f6e49642c3944724c513237616b2f6633746c5142362f4c49782f797455657a4b58576b5a667a6a646a7330727a734d3d066865696768742c7642784f4c6b4c6d5456445866494c75527755376e7139594d485148636b30435766582b53494c686f426f3d066f726967696e2c586b79746170716f766578675354317a53386d7279716a4554346677564c4a596c394177666c6535374f6f3d0773706f6e736f722c666e4c5053337567655757452f6c724c524e6747547662556f3230667769575635634371594f512b4674413d0c77616c6c657456656e646f722c6d55754569756e74583667317a6353716e4b2f42737161574e61395938334578616837444b57754c326c343d'
  )
  const receiptTampered = Buffer.from(receiptPreimage)
  receiptTampered[receiptTampered.indexOf(Buffer.from('origin')) + 8] ^= 0x01
  const receiptSig = fromHex('3045022100f431c48e22ee914ef6e1e98220e13e30d8049b1328dfa2a07a89728ee13da7af022062896e90efd429c3633e8eeddea054594adbf49e37acaba3c9e2a32926e8771e')
  const receiptSigningPub = '022ca1853a904300e502b63230e507c166869f4a2becb9ddae51902c61360680d8'

  const claimCanonical = Buffer.from(
    '{"auctionId":"qGLkBXQRMiGq9WxrFxaURDYkGf6cOHxlwEjAgF5AqeI=","payTo":"030968f1ab174a293edd298402fe70f2b6a8a4345c4018af0e5df36c1e278d97cd","protocol":"metanet-connect-claim","version":1}',
    'utf8'
  )
  const claimSig = fromHex('304402200df3a0f4e763ec8bc1180ed2235c7c5aab2f16e9a0c91aa106a6a3f5a9d2b08f022061a013ebeeb041d1e35c53167984ecdaa1a1d309bd605209e0724a9b0153970e')
  const claimSigningPub = '0327a7d3ea726715d7dce5ed0f2a36bb3b9b1c9922c45db14dbfb39f9d9fca9b59'

  const retentionCanonical = Buffer.from(
    '{"auctionId":"qGLkBXQRMiGq9WxrFxaURDYkGf6cOHxlwEjAgF5AqeI=","protocol":"metanet-connect-retention","retentionHeight":896460,"subject":"030968f1ab174a293edd298402fe70f2b6a8a4345c4018af0e5df36c1e278d97cd","transactedWithThirdParty":true,"version":1}',
    'utf8'
  )
  const retentionFlipped = Buffer.from(retentionCanonical.toString('utf8').replace('true', 'false'), 'utf8')
  const retentionSig = fromHex('3045022100e14e2225471b417595cacdb2356ced6be315d636ec46b724e32be5dc3ac37d1702200c7ece2604b967021226b6c608ab1a73ed4d202ecb8920a78ef5a2888998e3a8')
  const retentionSigningPub = '02b88aef420af4f1c7e9292e90bf870363073016b69a11ace64d67aaabf2356534'

  const order = fromHex('fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141')
  const maxU64 = { $: 'U64', lo: 0xffffffff, hi: 0xffffffff }

  const verifySig = (pub, role, payload, sig) =>
    unwrap(bend.verify_choice_signature(list(pub), role, list(payload), list(sig)), bytesHex)

  const campaignNonByteVendor = {
    $: 'SponsoredCampaign',
    campaign_id: list(Buffer.alloc(32, 6)),
    wallet_vendor_id: list([1, 256]),
    commitment_hash: list(Buffer.alloc(32, 7)),
    bounty_voucher_ref: list(Buffer.alloc(32, 8)),
    sealed_bid_ok: true,
  }

  // BRC-210 independent canonical score bytes and digest
  const scoreBytes = Buffer.from('{"grid":[16,16],"layers":[],"protocol":"derived-collectibles","type":"iDB79v3araIhb1GLVn21KzfM6n8KJHT2qvXn9hUswpo=","version":1}', 'utf8')
  const scoreDigest = sha256(scoreBytes)
  const scoreTampered = Buffer.from(scoreBytes.toString('utf8').replace('16,16', '16,17'), 'utf8')

  const bands = list([u64(100), u64(1000), u64(10000)])
  const badOrderBands = list([u64(100), u64(100)])
  const sixteenBands = list(Array.from({ length: 16 }, (_, i) => u64(i + 1)))

  return [
    // BRC-300 A.1 derived type identifiers
    ['brc300-type-offer', bytesB64(bend.choice_type_digest({ $: 'ChoiceOfferType' })), 'ib+7gKQf+w+DxKnFuWqVajxR7QIliw6wETwG+hasyxE='],
    ['brc300-type-receipt', bytesB64(bend.choice_type_digest({ $: 'ChoiceReceiptType' })), 'ed3Kq2moHEFDShm3hzFmq0UmD8x2j+jh896zXBToz3o='],
    ['brc300-type-campaign', bytesB64(bend.choice_type_digest({ $: 'ChoiceCampaignType' })), 'bcAznTfSJH5Xfpp3cQLuVnUjzY4+Od4C3FJ/kclUVTk='],
    ['brc300-type-settlement', bytesB64(bend.choice_type_digest({ $: 'ChoiceSettlementType' })), 'w742NXb/0eQKFvlxY7NleqYLdSumb0546Eq3sFtR5CQ='],

    // BRC-300 A.2 & A.3 commitment batch, domain separation from BRC-227, negative opening
    ['brc300-salt-0', unwrap(bend.derive_bounty_salt(list(sponsorPriv1), list(campaignRef1), 0), bytesHex), salt1_0],
    ['brc300-commitment-0', unwrap(bend.derive_bounty_commitment(list(sponsorPriv1), list(campaignRef1), 0, u64(21000)), bytesHex), comm1_0],
    ['brc300-salt-1', unwrap(bend.derive_bounty_salt(list(sponsorPriv1), list(campaignRef1), 1), bytesHex), salt1_1],
    ['brc300-commitment-1', unwrap(bend.derive_bounty_commitment(list(sponsorPriv1), list(campaignRef1), 1, u64(21000)), bytesHex), comm1_1],
    ['brc300-voucher-key-domain-separation', unwrap(bend.derive_voucher_key(list(sponsorPriv1), list(campaignRef1), 0), bytesHex), voucherKey1_0],
    ['brc300-rival-salt-0', unwrap(bend.derive_bounty_salt(list(sponsorPriv2), list(campaignRef2), 0), bytesHex), salt2_0],
    ['brc300-rival-commitment-0', unwrap(bend.derive_bounty_commitment(list(sponsorPriv2), list(campaignRef2), 0, u64(12000)), bytesHex), comm2_0],
    ['brc300-open-valid', unwrap(bend.verify_bounty_opening(u64(21000), list(fromHex(salt1_0)), list(fromHex(comm1_0))), () => 'ok'), 'ok'],
    ['brc300-negative-commitment-hash', unwrap(bend.compute_bounty_commitment(u64(20999), list(fromHex(salt1_0))), bytesHex), negComm],
    ['brc300-open-one-sat-low', unwrap(bend.verify_bounty_opening(u64(20999), list(fromHex(salt1_0)), list(fromHex(comm1_0))), () => 'ok'), 'ChoiceCommitmentMismatch'],
    ['brc300-salt-rejects-order-key', unwrap(bend.derive_bounty_salt(list(order), list(campaignRef1), 0), bytesHex), 'ChoiceInvalidSponsorScalar'],
    ['brc300-salt-rejects-short-ref', unwrap(bend.derive_bounty_salt(list(sponsorPriv1), list(campaignRef1.subarray(1)), 0), bytesHex), 'ChoiceInvalidCampaignRef'],
    ['brc300-open-rejects-nonbyte-salt', unwrap(bend.verify_bounty_opening(u64(21000), list([256, ...fromHex(salt1_0).subarray(1)]), list(fromHex(comm1_0))), () => 'ok'), 'ChoiceInvalidSalt'],
    ['brc300-open-rejects-short-commitment', unwrap(bend.verify_bounty_opening(u64(21000), list(fromHex(salt1_0)), list(fromHex(comm1_0).subarray(1))), () => 'ok'), 'ChoiceInvalidCommitment'],

    // BRC-300 A.4–A.7 published signatures and negative controls
    ['brc300-offer-sig-valid', verifySig(housePub, { $: 'ChoiceOfferRole' }, offerCanonical, offerSig), offerSigningPub],
    ['brc300-offer-sig-tampered', verifySig(housePub, { $: 'ChoiceOfferRole' }, offerTampered, offerSig), 'ChoiceInvalidSignature'],
    ['brc300-offer-sig-wrong-role', verifySig(housePub, { $: 'ChoiceCampaignRole' }, offerCanonical, offerSig), 'ChoiceInvalidSignature'],
    ['brc300-receipt-sig-valid', verifySig(sitePub, { $: 'ChoiceReceiptRole', serial_b64: receiptSerial }, receiptPreimage, receiptSig), receiptSigningPub],
    ['brc300-receipt-sig-tampered-origin', verifySig(sitePub, { $: 'ChoiceReceiptRole', serial_b64: receiptSerial }, receiptTampered, receiptSig), 'ChoiceInvalidSignature'],
    ['brc300-claim-sig-valid', verifySig(newcomerPub, { $: 'ChoiceClaimRole', auction_id: auctionId }, claimCanonical, claimSig), claimSigningPub],
    ['brc300-claim-empty-auction-id', verifySig(newcomerPub, { $: 'ChoiceClaimRole', auction_id: '' }, claimCanonical, claimSig), 'ChoiceInvalidKeyId'],
    ['brc300-retention-sig-valid', verifySig(newcomerPub, { $: 'ChoiceRetentionRole', auction_id: auctionId }, retentionCanonical, retentionSig), retentionSigningPub],
    ['brc300-retention-sig-flipped-bit', verifySig(newcomerPub, { $: 'ChoiceRetentionRole', auction_id: auctionId }, retentionFlipped, retentionSig), 'ChoiceInvalidSignature'],
    ['brc300-retention-sig-wrong-role', verifySig(newcomerPub, { $: 'ChoiceClaimRole', auction_id: auctionId }, retentionCanonical, retentionSig), 'ChoiceInvalidSignature'],
    ['brc300-sig-rejects-nonbyte-message', verifySig(housePub, { $: 'ChoiceOfferRole' }, [256, ...offerCanonical.subarray(1)], offerSig), 'ChoiceInvalidMessageBytes'],
    ['brc300-sig-rejects-nonbyte-sig', verifySig(housePub, { $: 'ChoiceOfferRole' }, offerCanonical, [256, ...offerSig.subarray(1)]), 'ChoiceInvalidSignature'],
    ['brc300-sig-rejects-invalid-pub', verifySig(Buffer.concat([Buffer.of(2), Buffer.alloc(32, 255)]), { $: 'ChoiceOfferRole' }, offerCanonical, offerSig), 'ChoiceInvalidSignerKey'],

    // BRC-300 bounds and untrusted byte-domain checks
    ['brc300-campaign-vendor-nonbyte', bend.sponsored_campaign_valid(campaignNonByteVendor), false],
    ['brc300-bounds-valid', unwrap(bend.choice_campaign_bounds_ok(u64(21000), u64(5000), u64(7000), u64(210000), u64(12000), u64(144), u64(4320), u64(892000), u64(898000)), () => 'ok'), 'ok'],
    ['brc300-bounds-zero-site-share-ok', unwrap(bend.choice_campaign_bounds_ok(u64(21000), u64(5000), u64(0), u64(21000), u64(5000), u64(6), u64(0), u64(1), u64(2)), () => 'ok'), 'ok'],
    ['brc300-bounds-share-exceeds-bounty', unwrap(bend.choice_campaign_bounds_ok(u64(21000), u64(5000), u64(21001), u64(210000), u64(50000), u64(144), u64(1008), u64(1), u64(10)), () => 'ok'), 'ChoiceInvalidBounds'],
    ['brc300-bounds-maturity-below-6', unwrap(bend.choice_campaign_bounds_ok(u64(21000), u64(5000), u64(0), u64(21000), u64(5000), u64(5), u64(0), u64(1), u64(10)), () => 'ok'), 'ChoiceInvalidBounds'],
    ['brc300-bounds-retention-below-1008', unwrap(bend.choice_campaign_bounds_ok(u64(21000), u64(5000), u64(1), u64(21000), u64(5001), u64(6), u64(1007), u64(1), u64(10)), () => 'ok'), 'ChoiceInvalidBounds'],
    ['brc300-bounds-placement-overflow', unwrap(bend.choice_campaign_bounds_ok(maxU64, maxU64, u64(1), maxU64, maxU64, u64(6), u64(1008), u64(1), u64(10)), () => 'ok'), 'ChoiceOverflow'],
    ['brc300-offer-expiry-ok', unwrap(bend.choice_offer_expiry_ok(u64(892140), u64(892284)), () => 'ok'), 'ok'],
    ['brc300-offer-expiry-over-144', unwrap(bend.choice_offer_expiry_ok(u64(892140), u64(892285)), () => 'ok'), 'ChoiceInvalidBounds'],
    ['brc300-offer-expiry-before-request', unwrap(bend.choice_offer_expiry_ok(u64(892140), u64(892139)), () => 'ok'), 'ChoiceInvalidBounds'],
    ['brc300-opening-delay-floor-144', unwrap(bend.choice_opening_delay_ok(u64(1000), u64(6), u64(1144)), () => 'ok'), 'ok'],
    ['brc300-opening-delay-early', unwrap(bend.choice_opening_delay_ok(u64(1000), u64(6), u64(1143)), () => 'ok'), 'ChoiceInvalidBounds'],
    ['brc300-opening-delay-maturity-wins', unwrap(bend.choice_opening_delay_ok(u64(1000), u64(200), u64(1199)), () => 'ok'), 'ChoiceInvalidBounds'],
    ['brc300-chooser-slots-valid', bend.choice_chooser_slots_ok(5, 2), true],
    ['brc300-chooser-slots-rejects-excess', bend.choice_chooser_slots_ok(5, 3), false],
    ['brc300-chooser-slots-rejects-one', bend.choice_chooser_slots_ok(1, 0), false],

    // BRC-210 §§2.5–3.1 derived types, score digest, bands, repeat, ceilings, confidence
    ['brc210-score-type-id', bytesB64(bend.collectible_type_digest({ $: 'CollectibleScoreType' })), 'iDB79v3araIhb1GLVn21KzfM6n8KJHT2qvXn9hUswpo='],
    ['brc210-mark-type-id', bytesB64(bend.collectible_type_digest({ $: 'CollectibleMarkType' })), '4zYAcdXK54vxfdCPLF4mdYbDA7Ew97HDvIJOqVs68sw='],
    ['brc210-score-digest-valid', unwrap(bend.verify_score_digest(list(scoreBytes), list(scoreDigest)), bytesHex), toHex(scoreDigest)],
    ['brc210-score-digest-mismatch', unwrap(bend.verify_score_digest(list(scoreTampered), list(scoreDigest)), bytesHex), 'CollectibleDigestMismatch'],
    ['brc210-score-digest-nonbyte', unwrap(bend.verify_score_digest(list([256, ...scoreBytes.subarray(1)]), list(scoreDigest)), bytesHex), 'CollectibleInvalidScoreBytes'],
    ['brc210-score-digest-short-expected', unwrap(bend.verify_score_digest(list(scoreBytes), list(scoreDigest.subarray(1))), bytesHex), 'CollectibleInvalidDigest'],
    ['brc210-band-below-first', unwrap(bend.resolve_band_index(u64(99), bands, 4), v => v), 0],
    ['brc210-band-at-first', unwrap(bend.resolve_band_index(u64(100), bands, 4), v => v), 1],
    ['brc210-band-at-top', unwrap(bend.resolve_band_index(u64(10000), bands, 4), v => v), 3],
    ['brc210-band-wrong-entry-count', unwrap(bend.resolve_band_index(u64(100), bands, 3), v => v), 'CollectibleBadBands'],
    ['brc210-band-non-ascending', unwrap(bend.resolve_band_index(u64(100), badOrderBands, 3), v => v), 'CollectibleBadBands'],
    ['brc210-band-ceiling-exceeded', unwrap(bend.resolve_band_index(u64(100), sixteenBands, 17), v => v), 'CollectibleCeilingExceeded'],
    ['brc210-repeat-exact', unwrap(bend.resolve_repeat_count(u64(10), u64(3), 10), v => v), 3],
    ['brc210-repeat-capped', unwrap(bend.resolve_repeat_count(u64(1000), u64(3), 64), v => v), 64],
    ['brc210-repeat-u64-max-no-overflow', unwrap(bend.resolve_repeat_count(maxU64, maxU64, 64), v => v), 1],
    ['brc210-repeat-zero-divisor', unwrap(bend.resolve_repeat_count(u64(10), u64(0), 10), v => v), 'CollectibleBadDivisor'],
    ['brc210-repeat-bound-over-64', unwrap(bend.resolve_repeat_count(u64(10), u64(1), 65), v => v), 'CollectibleCeilingExceeded'],
    ['brc210-ceilings-at-limit', bend.score_ceilings_ok(16, 32, u64(1048576), u64(8388608)), true],
    ['brc210-ceilings-over-layers', bend.score_ceilings_ok(17, 32, u64(1048576), u64(8388608)), false],
    ['brc210-ceilings-over-total-bytes', bend.score_ceilings_ok(16, 32, u64(1048576), u64(8388609)), false],
    ['brc210-confidence-depth-99', bend.confidence_from_depth(u64(99)).$, 'EpProbable'],
    ['brc210-confidence-depth-100', bend.confidence_from_depth(u64(100)).$, 'EpSettled'],
    ['brc210-confidence-weakest-link', bend.confidence_join({ $: 'EpSettled' }, { $: 'EpAsserted' }).$, 'EpAsserted'],
    ['brc210-confidence-witnessed-beats-probable', bend.confidence_join({ $: 'EpProbable' }, { $: 'EpWitnessed' }).$, 'EpWitnessed'],
  ]
}
