import { createCipheriv, createECDH, createHash, createHmac, createPrivateKey, createSign } from 'node:crypto'

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n
const sha256 = bytes => createHash('sha256').update(bytes).digest()
const hmac256 = (key, data) => createHmac('sha256', key).update(data).digest()
const toHex = bytes => Buffer.from(bytes).toString('hex')
const u64be = n => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b }
const modN = x => ((x % N) + N) % N
const bigTo32 = x => Buffer.from(x.toString(16).padStart(64, '0'), 'hex')

function pubCompressed(priv) {
  const e = createECDH('secp256k1')
  e.setPrivateKey(priv)
  return e.getPublicKey(null, 'compressed')
}

function ecdhCompressed(priv, pub) {
  const e = createECDH('secp256k1')
  e.setPrivateKey(priv)
  const raw = e.computeSecret(pub)
  // Compute uncompressed point to get y parity for compressed SEC shared point.
  // Since Node ECDH returns x-only, derive shared scalar = priv * pubPriv using pubPriv in test oracle.
  return raw
}

function ecdhSharedPointCompressed(privA, privB) {
  const prod = modN(BigInt('0x' + privA.toString('hex')) * BigInt('0x' + privB.toString('hex')))
  return pubCompressed(bigTo32(prod))
}

function signDerSecp256k1(priv32, msg) {
  // Build SEC1 ECPrivateKey DER for secp256k1 (OID 1.3.132.0.10 = 06 05 2b 81 04 00 0a)
  const sec1 = Buffer.concat([
    Buffer.from('302e0201010420', 'hex'),
    priv32,
    Buffer.from('a00706052b8104000a', 'hex'),
  ])
  const keyObj = createPrivateKey({ key: sec1, format: 'der', type: 'sec1' })
  return createSign('sha256').update(msg).sign(keyObj)
}

function brc77Sign(signerPriv, verifierPrivOrNull, keyId32, message) {
  const anyonePriv = Buffer.alloc(32); anyonePriv[31] = 1
  const vPriv = verifierPrivOrNull ?? anyonePriv
  const signerPub = pubCompressed(signerPriv)
  const verifierField = verifierPrivOrNull ? pubCompressed(verifierPrivOrNull) : Buffer.of(0)
  const shared = ecdhSharedPointCompressed(signerPriv, vPriv)
  const invoice = Buffer.from('2-message signing-' + keyId32.toString('base64'), 'utf8')
  const tweak = hmac256(shared, invoice)
  const childPriv = bigTo32(modN(BigInt('0x' + signerPriv.toString('hex')) + BigInt('0x' + tweak.toString('hex'))))
  const der = signDerSecp256k1(childPriv, message)
  return Buffer.concat([Buffer.of(0x42, 0x42, 0x33, 0x01), signerPub, verifierField, keyId32, der])
}

function brc78Encrypt(senderPriv, recipientPriv, keyId32, iv32, plaintext, versionBytes = Buffer.of(0x42, 0x42, 0x10, 0x33)) {
  const senderPub = pubCompressed(senderPriv)
  const recipientPub = pubCompressed(recipientPriv)
  const shared = ecdhSharedPointCompressed(senderPriv, recipientPriv)
  const invoice = Buffer.from('2-message encryption-' + keyId32.toString('base64'), 'utf8')
  const tweak = hmac256(shared, invoice)
  const tweakN = BigInt('0x' + tweak.toString('hex'))
  const childSenderPriv = bigTo32(modN(BigInt('0x' + senderPriv.toString('hex')) + tweakN))
  const childRecipPriv = bigTo32(modN(BigInt('0x' + recipientPriv.toString('hex')) + tweakN))
  const symKey = ecdhSharedPointCompressed(childSenderPriv, childRecipPriv).subarray(1)
  const cipher = createCipheriv('aes-256-gcm', symKey, iv32)
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()])
  const tag = cipher.getAuthTag()
  return Buffer.concat([versionBytes, senderPub, recipientPub, keyId32, iv32, ct, tag])
}

export function lchCases(bend, { list, items, u64 }) {
  function unwrap(result, extract) {
    if (result.$ === 'Done') return extract(result.value)
    const tags = []
    for (let error = result.error; error; error = error.error) tags.push(error.$)
    return tags.slice(0, 4).join('/')
  }
  const bytesHex = xs => toHex(items(xs))
  const none = { $: 'None' }
  const some = value => ({ $: 'Some', value })
  const maxU64 = { $: 'U64', lo: 0xffffffff, hi: 0xffffffff }
  const anyonePriv = Buffer.alloc(32); anyonePriv[31] = 1

  const sellerPriv = Buffer.alloc(32, 0x11)
  const sellerPub = pubCompressed(sellerPriv)
  const buyerPriv = Buffer.alloc(32, 0x22)
  const buyerPub = pubCompressed(buyerPriv)
  const otherPriv = Buffer.alloc(32, 0x33)
  const otherPub = pubCompressed(otherPriv)

  // 1. BRC-170 §1.1 LCH framing
  const hdrCbor = Buffer.from('a1636c636801', 'hex')
  const ctBytes = Buffer.from('0102030405060708090a0b0c0d0e0f1011121314', 'hex')
  const ctDigest = sha256(ctBytes)
  const lchInline = Buffer.concat([Buffer.of(0x4c, 0x43, 0x48, 0x01), u64be(hdrCbor.length), hdrCbor, ctBytes])
  const lchDetached = Buffer.concat([Buffer.of(0x4c, 0x43, 0x48, 0x01), u64be(hdrCbor.length), hdrCbor])
  const lchBadMagic = Buffer.concat([Buffer.of(0x4c, 0x43, 0x48, 0x02), u64be(hdrCbor.length), hdrCbor])
  const lchHugeHdr = Buffer.concat([Buffer.of(0x4c, 0x43, 0x48, 0x01), u64be(0x100000000n), hdrCbor])
  const ctTampered = Buffer.from(ctBytes); ctTampered[0] ^= 0x80
  const lchTamperedCt = Buffer.concat([Buffer.of(0x4c, 0x43, 0x48, 0x01), u64be(hdrCbor.length), hdrCbor, ctTampered])

  function checkFrame(raw, expLen = ctBytes.length, expDig = ctDigest, hasLocator = false) {
    const parsed = bend.parse_lch_file(list(raw))
    if (parsed.$ !== 'Done') return unwrap(parsed, () => 'ok')
    return unwrap(
      bend.verify_lch_container_ciphertext(parsed.value, u64(expLen), list(expDig), hasLocator),
      f => [bytesHex(f.header_cbor), bytesHex(f.ciphertext)]
    )
  }

  // 2. BRC-170 §§2.1–2.2 object IDs and BRC-77 signed objects
  const offerBody = Buffer.from('a26776657273696f6e0165617373657402', 'hex')
  const offerPreimage = Buffer.concat([Buffer.from('LCH/offer/1', 'utf8'), Buffer.of(0), offerBody])
  const offerId = sha256(offerPreimage)
  const keyId77 = Buffer.alloc(32, 0x77)
  const offerSigAnyone = brc77Sign(sellerPriv, null, keyId77, offerPreimage)
  const offerSigDesignated = brc77Sign(sellerPriv, buyerPriv, keyId77, offerPreimage)
  const offerBodyTampered = Buffer.from(offerBody); offerBodyTampered[offerBodyTampered.length - 1] ^= 1

  const reqBody = Buffer.from('a16372657101', 'hex')
  const reqPreimage = Buffer.concat([Buffer.from('LCH/license-request/1', 'utf8'), Buffer.of(0), reqBody])
  const reqId = sha256(reqPreimage)
  const reqSigDesignated = brc77Sign(buyerPriv, sellerPriv, keyId77, reqPreimage)

  // 3. BRC-170 §§8.1–8.2 segmented AES-256-GCM
  const encId = Buffer.alloc(32, 0xaa)
  const noncePrefix = Buffer.from('11223344', 'hex')
  const cek0 = Buffer.alloc(32, 0x41)
  const cek1 = Buffer.alloc(32, 0x42)
  const keyId0 = sha256(Buffer.concat([Buffer.from('LCH key id v1', 'utf8'), Buffer.of(0), cek0]))
  const keyId1 = sha256(Buffer.concat([Buffer.from('LCH key id v1', 'utf8'), Buffer.of(0), cek1]))

  const ptAll = Buffer.from('0123456789abcdefFEDCBA9876543210hello', 'utf8') // 37 bytes: 16 + 16 + 5
  const segSize = 16
  const segCount = 3
  const ctTotalLen = ptAll.length + 16 * segCount // 85

  function encryptSegment(cek, kid, idx, count, ptLen, ptChunk) {
    const iv = Buffer.concat([noncePrefix, u64be(idx)])
    const aad = Buffer.concat([
      Buffer.from('LCH A256GCM segmented v1', 'utf8'), Buffer.of(0),
      encId, u64be(idx), u64be(count), u64be(ptLen), kid,
    ])
    const cipher = createCipheriv('aes-256-gcm', cek, iv)
    cipher.setAAD(aad)
    const ct = Buffer.concat([cipher.update(ptChunk), cipher.final()])
    return Buffer.concat([ct, cipher.getAuthTag()])
  }

  const rec0 = encryptSegment(cek0, keyId0, 0, segCount, ptAll.length, ptAll.subarray(0, 16))
  const rec1 = encryptSegment(cek0, keyId0, 1, segCount, ptAll.length, ptAll.subarray(16, 32))
  const rec2 = encryptSegment(cek1, keyId1, 2, segCount, ptAll.length, ptAll.subarray(32, 37))
  const rec0TamperedTag = Buffer.from(rec0); rec0TamperedTag[rec0TamperedTag.length - 1] ^= 0x01

  const desc = {
    $: 'LchSegmentedDescriptor',
    encryption_id: list(encId),
    plaintext_length: u64(ptAll.length),
    segment_size: u64(segSize),
    segment_count: u64(segCount),
    ciphertext_length: u64(ctTotalLen),
    nonce_prefix: list(noncePrefix),
    key_periods: list([
      { $: 'LchKeyPeriod', key_id: list(keyId0), first_segment: u64(0), segment_count: u64(2) },
      { $: 'LchKeyPeriod', key_id: list(keyId1), first_segment: u64(2), segment_count: u64(1) },
    ]),
  }

  const descBadPeriods = {
    ...desc,
    key_periods: list([
      { $: 'LchKeyPeriod', key_id: list(keyId0), first_segment: u64(0), segment_count: u64(1) },
      { $: 'LchKeyPeriod', key_id: list(keyId1), first_segment: u64(2), segment_count: u64(1) },
    ]),
  }
  const descBadCtLen = { ...desc, ciphertext_length: u64(ctTotalLen + 1) }

  // Empty plaintext (1 segment, tag-only 16-byte record)
  const emptyRec = encryptSegment(cek0, keyId0, 0, 1, 0, Buffer.alloc(0))
  const emptyDesc = {
    $: 'LchSegmentedDescriptor',
    encryption_id: list(encId),
    plaintext_length: u64(0),
    segment_size: u64(16),
    segment_count: u64(1),
    ciphertext_length: u64(16),
    nonce_prefix: list(noncePrefix),
    key_periods: list([{ $: 'LchKeyPeriod', key_id: list(keyId0), first_segment: u64(0), segment_count: u64(1) }]),
  }

  // 4. BRC-170 §§10.3–10.4 CEK grants
  const rawGrant = Buffer.concat([keyId0, cek0])
  const rawGrantWrongEmb = Buffer.concat([keyId1, cek0])
  const iv78 = Buffer.alloc(32, 0x55)
  const brc78Grant = brc78Encrypt(sellerPriv, buyerPriv, keyId77, iv78, rawGrant)
  const brc78ReversedVer = brc78Encrypt(sellerPriv, buyerPriv, keyId77, iv78, rawGrant, Buffer.of(0x10, 0x33, 0x42, 0x42))

  // 5. BRC-198 settlement packets & bindings
  const covBody = Buffer.from('{"assetId":"01","buyer":"02","version":1}', 'utf8')
  const covPreimage = Buffer.concat([Buffer.from('BRC-OUTPUT/1/lch-covenant-settlement', 'utf8'), Buffer.of(0), covBody])
  const covId = sha256(covPreimage)
  const covSig = brc77Sign(sellerPriv, null, keyId77, covPreimage)
  const covTampered = Buffer.from(covBody.toString('utf8').replace('"01"', '"02"'), 'utf8')

  const lookBody = Buffer.from('{"assetId":"01","funding":{"outputIndex":0},"version":1}', 'utf8')
  const lookPreimage = Buffer.concat([Buffer.from('BRC-OUTPUT/1/lch-lookup-settlement', 'utf8'), Buffer.of(0), lookBody])
  const lookId = sha256(lookPreimage)
  const lookSig = brc77Sign(sellerPriv, null, keyId77, lookPreimage)

  const assetId = Buffer.alloc(32, 0x0a)
  const relDigest = Buffer.alloc(32, 0x0b)
  const bindingClaim = (overrides = {}) => ({
    $: 'Brc198BindingClaim',
    request_buyer: list(buyerPub),
    license_subject: list(buyerPub),
    settlement_buyer: list(buyerPub),
    offer_seller: list(sellerPub),
    settlement_seller: list(sellerPub),
    request_id: list(reqId),
    settlement_request_id: list(reqId),
    offer_id: list(offerId),
    settlement_offer_id: list(offerId),
    asset_id: list(assetId),
    settlement_asset_id: list(assetId),
    duty_uid: 'duty-1',
    settlement_duty_uid: 'duty-1',
    release_digest: list(relDigest),
    settlement_release_digest: list(relDigest),
    expected_satoshis: u64(5000),
    settlement_satoshis: u64(5000),
    ...overrides,
  })

  return [
    // BRC-170 §1.1 framing
    ['lch-frame-inline-valid', checkFrame(lchInline), [toHex(hdrCbor), toHex(ctBytes)]],
    ['lch-frame-detached-with-locator', checkFrame(lchDetached, ctBytes.length, ctDigest, true), [toHex(hdrCbor), '']],
    ['lch-frame-detached-without-locator', checkFrame(lchDetached, ctBytes.length, ctDigest, false), 'LchCiphertextLengthMismatch'],
    ['lch-frame-bad-magic', checkFrame(lchBadMagic), 'LchBadMagic'],
    ['lch-frame-truncated', checkFrame(lchInline.subarray(0, 14)), 'LchTruncated'],
    ['lch-frame-header-overflow', checkFrame(lchHugeHdr), 'LchHeaderLengthOverflow'],
    ['lch-frame-nonbyte', checkFrame([256, ...lchInline.subarray(1)]), 'LchBadBytes'],
    ['lch-frame-ct-length-mismatch', checkFrame(lchInline, ctBytes.length + 1), 'LchCiphertextLengthMismatch'],
    ['lch-frame-ct-digest-mismatch', checkFrame(lchTamperedCt), 'LchCiphertextDigestMismatch'],

    // BRC-170 §§2.1–2.2 preimage, IDs, signed objects
    ['lch-object-id-offer', unwrap(bend.lch_object_id({ $: 'LchOffer' }, list(offerBody)), bytesHex), toHex(offerId)],
    ['lch-signed-offer-anyone-valid', unwrap(bend.verify_lch_signed_object({ $: 'LchOffer' }, list(offerBody), list(offerSigAnyone), list(sellerPub), true, list(anyonePriv)), v => [bytesHex(v.object_id), bytesHex(v.signer)]), [toHex(offerId), toHex(sellerPub)]],
    ['lch-signed-request-designated-valid', unwrap(bend.verify_lch_signed_object({ $: 'LchLicenseRequest' }, list(reqBody), list(reqSigDesignated), list(buyerPub), false, list(sellerPriv)), v => [bytesHex(v.object_id), bytesHex(v.signer)]), [toHex(reqId), toHex(buyerPub)]],
    ['lch-signed-offer-rejects-designated-when-anyone-required', unwrap(bend.verify_lch_signed_object({ $: 'LchOffer' }, list(offerBody), list(offerSigDesignated), list(sellerPub), true, list(buyerPriv)), () => 'ok'), 'LchRequiresAnyoneVerifier'],
    ['lch-signed-offer-wrong-signer-role', unwrap(bend.verify_lch_signed_object({ $: 'LchOffer' }, list(offerBody), list(offerSigAnyone), list(otherPub), true, list(anyonePriv)), () => 'ok'), 'LchSignerRoleMismatch'],
    ['lch-signed-offer-tampered-body', unwrap(bend.verify_lch_signed_object({ $: 'LchOffer' }, list(offerBodyTampered), list(offerSigAnyone), list(sellerPub), true, list(anyonePriv)), () => 'ok'), 'LchSignatureFailed/BadSignature'],
    ['lch-signed-offer-cross-type-domain', unwrap(bend.verify_lch_signed_object({ $: 'LchLicense' }, list(offerBody), list(offerSigAnyone), list(sellerPub), true, list(anyonePriv)), () => 'ok'), 'LchSignatureFailed/BadSignature'],

    // BRC-170 §1.5 validity intervals
    ['lch-interval-at-start', unwrap(bend.lch_interval_active(u64(100), some(u64(200)), u64(100)), () => 'ok'), 'ok'],
    ['lch-interval-before-end', unwrap(bend.lch_interval_active(u64(100), some(u64(200)), u64(199)), () => 'ok'), 'ok'],
    ['lch-interval-at-end-expired', unwrap(bend.lch_interval_active(u64(100), some(u64(200)), u64(200)), () => 'ok'), 'LchExpired'],
    ['lch-interval-before-start', unwrap(bend.lch_interval_active(u64(100), some(u64(200)), u64(99)), () => 'ok'), 'LchNotYetValid'],
    ['lch-interval-empty-window-invalid', unwrap(bend.lch_interval_active(u64(200), some(u64(200)), u64(200)), () => 'ok'), 'LchInvalidValidityWindow'],
    ['lch-interval-unbounded-ok', unwrap(bend.lch_interval_active(u64(100), none, u64(999999)), () => 'ok'), 'ok'],

    // BRC-170 §§8.1–8.2 segmented AES-256-GCM
    ['lch-key-id-commitment', unwrap(bend.lch_key_id(list(cek0)), bytesHex), toHex(keyId0)],
    ['lch-segment-0-open', unwrap(bend.open_lch_segment(desc, list(cek0), u64(0), list(rec0)), bytesHex), toHex(ptAll.subarray(0, 16))],
    ['lch-segment-1-open', unwrap(bend.open_lch_segment(desc, list(cek0), u64(1), list(rec1)), bytesHex), toHex(ptAll.subarray(16, 32))],
    ['lch-segment-2-final-open', unwrap(bend.open_lch_segment(desc, list(cek1), u64(2), list(rec2)), bytesHex), toHex(ptAll.subarray(32, 37))],
    ['lch-segment-empty-plaintext-open', unwrap(bend.open_lch_segment(emptyDesc, list(cek0), u64(0), list(emptyRec)), bytesHex), ''],
    ['lch-segment-wrong-cek-commitment', unwrap(bend.open_lch_segment(desc, list(cek1), u64(0), list(rec0)), bytesHex), 'LchKeyCommitmentMismatch'],
    ['lch-segment-tampered-tag', unwrap(bend.open_lch_segment(desc, list(cek0), u64(0), list(rec0TamperedTag)), bytesHex), 'LchDecryptionFailed/AuthenticationFailed'],
    ['lch-segment-reordered-rejected', unwrap(bend.open_lch_segment(desc, list(cek0), u64(1), list(rec0)), bytesHex), 'LchDecryptionFailed/AuthenticationFailed'],
    ['lch-segment-out-of-range', unwrap(bend.open_lch_segment(desc, list(cek1), u64(3), list(rec2)), bytesHex), 'LchSegmentOutOfRange'],
    ['lch-segment-truncated-record', unwrap(bend.open_lch_segment(desc, list(cek0), u64(0), list(rec0.subarray(0, -1))), bytesHex), 'LchSegmentLengthMismatch'],
    ['lch-descriptor-gap-periods', unwrap(bend.validate_lch_descriptor(descBadPeriods), () => 'ok'), 'LchInvalidKeyPeriods'],
    ['lch-descriptor-bad-ct-len', unwrap(bend.validate_lch_descriptor(descBadCtLen), () => 'ok'), 'LchInvalidDescriptor'],

    // BRC-170 §§10.3–10.4 CEK grants
    ['lch-raw-grant-valid', unwrap(bend.verify_raw_cek_grant(list(rawGrant), list(keyId0)), bytesHex), toHex(cek0)],
    ['lch-raw-grant-wrong-embedded-id', unwrap(bend.verify_raw_cek_grant(list(rawGrantWrongEmb), list(keyId0)), bytesHex), 'LchBadKeyGrantPayload'],
    ['lch-raw-grant-commitment-mismatch', unwrap(bend.verify_raw_cek_grant(list(Buffer.concat([keyId1, cek0])), list(keyId1)), bytesHex), 'LchKeyCommitmentMismatch'],
    ['lch-brc78-grant-valid', unwrap(bend.open_brc78_cek_grant(list(brc78Grant), list(sellerPub), list(buyerPub), list(keyId0), list(buyerPriv)), bytesHex), toHex(cek0)],
    ['lch-brc78-grant-rejects-reversed-version', unwrap(bend.open_brc78_cek_grant(list(brc78ReversedVer), list(sellerPub), list(buyerPub), list(keyId0), list(buyerPriv)), bytesHex), 'LchBadKeyGrantVersion'],
    ['lch-brc78-grant-wrong-releaser', unwrap(bend.open_brc78_cek_grant(list(brc78Grant), list(otherPub), list(buyerPub), list(keyId0), list(buyerPriv)), bytesHex), 'LchKeyGrantSenderMismatch'],
    ['lch-brc78-grant-wrong-subject', unwrap(bend.open_brc78_cek_grant(list(brc78Grant), list(sellerPub), list(otherPub), list(keyId0), list(buyerPriv)), bytesHex), 'LchKeyGrantSubjectMismatch'],

    // BRC-198 settlement packets & bindings
    ['brc198-covenant-settlement-valid', unwrap(bend.verify_brc198_settlement_packet({ $: 'Brc198CovenantSettlement' }, list(covBody), list(covSig), list(sellerPub)), v => [bytesHex(v.object_id), bytesHex(v.signer)]), [toHex(covId), toHex(sellerPub)]],
    ['brc198-lookup-settlement-valid', unwrap(bend.verify_brc198_settlement_packet({ $: 'Brc198LookupSettlement' }, list(lookBody), list(lookSig), list(sellerPub)), v => [bytesHex(v.object_id), bytesHex(v.signer)]), [toHex(lookId), toHex(sellerPub)]],
    ['brc198-settlement-cross-kind-rejected', unwrap(bend.verify_brc198_settlement_packet({ $: 'Brc198LookupSettlement' }, list(covBody), list(covSig), list(sellerPub)), () => 'ok'), 'LchSignatureFailed/BadSignature'],
    ['brc198-settlement-wrong-seller', unwrap(bend.verify_brc198_settlement_packet({ $: 'Brc198CovenantSettlement' }, list(covBody), list(covSig), list(otherPub)), () => 'ok'), 'LchSignerRoleMismatch'],
    ['brc198-settlement-tampered-body', unwrap(bend.verify_brc198_settlement_packet({ $: 'Brc198CovenantSettlement' }, list(covTampered), list(covSig), list(sellerPub)), () => 'ok'), 'LchSignatureFailed/BadSignature'],
    ['brc198-recovery-window-exact', unwrap(bend.brc198_recovery_window_ok(u64(1000), u64(500), u64(100000), u64(101000)), () => 'ok'), 'ok'],
    ['brc198-recovery-window-floor-86400', unwrap(bend.brc198_recovery_window_ok(u64(1000), u64(100), u64(200), u64(87399)), () => 'ok'), 'LchRecoveryWindowTooShort'],
    ['brc198-recovery-window-overflow', unwrap(bend.brc198_recovery_window_ok(maxU64, u64(0), u64(0), maxU64), () => 'ok'), 'LchOverflow'],
    ['brc198-binding-coherent', unwrap(bend.verify_brc198_binding_coherence(bindingClaim()), () => 'ok'), 'ok'],
    ['brc198-binding-buyer-mismatch', unwrap(bend.verify_brc198_binding_coherence(bindingClaim({ settlement_buyer: list(otherPub) })), () => 'ok'), 'LchSettlementBindingMismatch'],
    ['brc198-binding-duty-mismatch', unwrap(bend.verify_brc198_binding_coherence(bindingClaim({ settlement_duty_uid: 'duty-2' })), () => 'ok'), 'LchSettlementBindingMismatch'],
    ['brc198-binding-satoshis-mismatch', unwrap(bend.verify_brc198_binding_coherence(bindingClaim({ settlement_satoshis: u64(4999) })), () => 'ok'), 'LchSettlementBindingMismatch'],
  ]
}
