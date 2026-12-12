import { createECDH, createHash } from 'node:crypto'
import { packagePolicy } from '../graph-sync/mined_output.mjs'

// BRC-2 and BRC-3 published Test Vectors. The fixed IV is only a fixture.
export function walletCryptoCases(bend, { list, items, u64 }) {
  const nil = { $: 'Nil' }, none = { $: 'None' }
  const some = value => ({ $: 'Some', value })
  const hex = text => Buffer.from(text, 'hex')
  const text = value => list(Buffer.from(value))
  const a = hex('6a2991c9de20e38b31d7ea147bf55f5039e4bbc073160f5e0d541d1f17e321b8')
  const anyone = hex('0000000000000000000000000000000000000000000000000000000000000001')
  const counterparty = hex('0294c479f762f6baa97fbcd4393564c1d7bd8336ebd15928135bbcf575cd1a71a1')
  const publishedCiphertext = hex('fccbd8b81da1dfd410c15e631f8c632b3decb8433669c72f0b13b87f02a57d09bcc3c4277882d55fba59401c015014d59f8562fd806971f7c598ec40a6cf718641263a187f918cce2f469254ba485f239a70b237487c')
  const publishedHmac = hex('51f01299a32dae5509f68e7dd185524cfe672eb6563bdb3d7e1eb0e8e964ea0e')
  const publishedSignature = hex('304402202b223a9cdb2032461df09b89583cc85ff3c6c91538528d7045c4aa499c062c300220767dfec92c57b1aa5d0bc1861246091fea1baab13660b58ca6c4900ee6766a69')
  const plain = text('BRC-2 Encryption Compliance Validated!')
  const hmacData = text('BRC-2 HMAC Compliance Validated!')
  const signData = text('BRC-3 Compliance Validated!')
  const context = (key, decision = 'PermitAuthorized', iv = publishedCiphertext.subarray(0, 32)) => ({
    $: 'WalletEngineContext', identity_priv: list(key), encrypt_iv: list(iv),
    action_state: { $: 'WalletState', drafts: nil, released: nil, outputs: nil, no_send_txids: nil },
    chain_view: { $: 'ChainView', anchor: { $: 'NoAnchor' }, base_height: u64(0), headers: nil },
    spv_policy: packagePolicy(u64), pending_draft: none, output_rows: nil, action_rows: nil,
    perm_decision: { $: decision, reason: 'fixture' },
  })
  const request = (method, name, protocol, data, key = counterparty) => ({
    $: 'Req' + method,
    args: {
      $: name, protocolID: { $: 'WalletProtocol', security: 2, name: text(protocol) },
      keyID: '42', counterparty: some({ $: 'Explicit', sec: list(key) }),
      privileged: none, privilegedReason: none, seekPermission: none, ...data,
    },
  })
  const run = (req, ctx = context(a)) => bend.execute_crypto(ctx, req).response
  const resultCode = response => response.$ === "RespError" ? response.error.code : response.$
  function bytes(response, field) {
    return response.result ? Buffer.from(items(response.result[field])).toString('hex') : response.$
  }
  const encrypt = plaintext => request('Encrypt', 'WalletEncryptArgs', 'BRC2 Test', { plaintext })
  const decrypt = ciphertext => request('Decrypt', 'WalletDecryptArgs', 'BRC2 Test', { ciphertext })
  const createHmac = request('CreateHmac', 'CreateHmacArgs', 'BRC2 Test', { data: hmacData })
  const verifyHmac = hmac => request('VerifyHmac', 'VerifyHmacArgs', 'BRC2 Test', { data: hmacData, hmac })
  const verifySignature = (data, signature, forSelf = false, key = counterparty, hash = none) =>
    request('VerifySignature', 'VerifySignatureArgs', 'BRC3 Test',
      { data, hashToDirectlyVerify: hash, signature, forSelf: some(forSelf) }, key)

  const pub = key => { const ecdh = createECDH('secp256k1'); ecdh.setPrivateKey(key); return ecdh.getPublicKey(null, 'compressed') }
  const digest = createHash('sha256').update('BRC-3 Compliance Validated!').digest()
  const signRequest = request('CreateSignature', 'CreateSignatureArgs', 'BRC3 Test',
    { data: none, hashToDirectlySign: some(list(digest)) }, pub(anyone))
  const signed = run(signRequest)
  if (signed.$ !== 'RespCreateSignature') throw Error('fixture signing failed: ' + JSON.stringify(signed))
  const sig = signed.result.signature
  const damaged = Buffer.from(publishedCiphertext)
  damaged[damaged.length - 1] ^= 1
  const badMac = Buffer.from(publishedHmac)
  badMac[0] ^= 1
  return [
    ['brc2-published-encrypt', bytes(run(encrypt(plain)), 'ciphertext'), publishedCiphertext.toString('hex')],
    ['brc2-published-decrypt', bytes(run(decrypt(list(publishedCiphertext))), 'plaintext'), Buffer.from(items(plain)).toString('hex')],
    ['brc2-reject-tag-change', resultCode(run(decrypt(list(damaged)))), 'ERR_DECRYPTION_FAILED'],
    ['brc2-reject-non-byte', resultCode(run(encrypt(list([256])))), 'ERR_INVALID_ARGS'],
    ['brc2-reject-short-iv', resultCode(run(encrypt(plain), context(a, 'PermitAuthorized', Buffer.alloc(31)))), 'ERR_INVALID_IV'],
    ['hmac-published-create', bytes(run(createHmac), 'hmac'), publishedHmac.toString('hex')],
    ['hmac-published-verify', run(verifyHmac(list(publishedHmac))).$, 'RespVerifyHmac'],
    ['hmac-reject-change', resultCode(run(verifyHmac(list(badMac)))), 'ERR_INVALID_HMAC'],
    ['brc3-published-verify', run(verifySignature(some(signData), list(publishedSignature)), context(anyone)).$, 'RespVerifySignature'],
    ['brc3-reject-message-change', resultCode(run(verifySignature(some(text('tampered')), list(publishedSignature)), context(anyone))), 'ERR_INVALID_SIGNATURE'],
    ['brc3-direct-digest-peer', run(verifySignature(none, sig, false, pub(a), some(list(digest))), context(anyone)).$, 'RespVerifySignature'],
    ['brc3-direct-digest-self', run(verifySignature(none, sig, true, pub(anyone), some(list(digest)))).$, 'RespVerifySignature'],
    ['brc3-reject-wrong-target', resultCode(run(verifySignature(none, sig, false, pub(anyone), some(list(digest))))), 'ERR_INVALID_SIGNATURE'],
    ['brc3-denied', resultCode(run(signRequest, context(a, 'PermitDenied'))), 'ERR_PERMISSION_DENIED'],
    ['brc3-prompt-required', resultCode(run(signRequest, context(a, 'PermitPromptRequired'))), 'ERR_PERMISSION_REQUIRED'],
    ['brc3-no-seek', resultCode(run({ ...signRequest, args: { ...signRequest.args, seekPermission: some(false) } },
      context(a, 'PermitPromptRequired'))), 'ERR_PERMISSION_DENIED'],
  ]
}
