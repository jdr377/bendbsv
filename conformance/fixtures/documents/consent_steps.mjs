// BRC-222, published vectors under “Steps, sections 5 and 6” and “Negative vectors”.
export function cases(bend, { list, items, u64 }) {
  const bytes = hex => list(Buffer.from(hex, 'hex'))
  const origin = bytes('25529c8906518496d9cd6959c681edd157f815c423a7f2b22fa7772628004a8f00000000')
  const firstDigest = '7abbb0987d0208deba172349ee062e9fee1d5816b9f1ae2869762ecc3dd8ef58'
  const secondDigest = '3afd6a394496791efb715b4c8b3bc7c7c1c931e9406378082dc8c2fbbb97abbd'
  const firstKey = bytes('038a86a19b251483297209914553530847176537bd4acf3d782bf080c0cd3bf6cc')
  const secondKey = bytes('02a0fe8cfb363ff086a56216fce7901e0e6b0043ab6955fabd0c8a44bef40219b7')
  const firstSig = bytes('3044022067020fd8a79668a8daab6b62ad85f0fed727dac52f6a6f86aad1893cb6eed19802202fc3bdf0b17e0709bf447298416fa22576b297447b3695be2fa27bc26c086b44')
  const secondSig = bytes('3045022100de07e1a7299bcdd1e43504d83a20e5c87e3c7a10f8c4be7607f1fbb10a5d2cad022051178f4b2ed03d2d289037b98087cedf9f42ddf6e31ab33ee78a4ef1acee87c7')
  const first = {
    $: 'ConsentStep', origin, step_index: 1, step_type: 1, party_id: 1,
    envelope_id: bytes('9057a77c1d7c924223b24c4af6858c519fb634ced1df2c71dc87b24d8c0d2428'),
    definition_commit: bytes('a0984d5718bdb0c5b7ba5cf35c8cd86360b2e74a2ce64e4768f154bac3c2d219'),
    docs_root: bytes('256e4b365d802c3913b2f851d47b629877057ce12fc2c4a6d6d7148c183c2caa'),
    prev_outpoint: origin, prev_digest: list(Buffer.alloc(32)),
    fields_hash: bytes('3f42418f22909602af3def9decd18db1fe9b10acc4054bae1a8e4d0eb90a19aa'),
    evidence_hash: list([]), signed_at: u64(1803461400),
  }
  const second = {
    ...first, step_index: 2, step_type: 2, party_id: 2,
    prev_outpoint: bytes('669f6807fd7d4b781714f3711a7322380d484633ba2b450d212e02bddb44911200000000'),
    prev_digest: bytes(firstDigest), fields_hash: list([]), signed_at: u64(1803465000),
  }
  const moved = { ...second, prev_outpoint: origin }
  function digest(step) {
    const result = bend.step_digest(step)
    return result.$ === 'Done' ? Buffer.from(items(result.value)).toString('hex') : result.error.$
  }
  function verify(step, key = secondKey, sig = secondSig) {
    const result = bend.signature_check(step, key, sig)
    return result.$ === 'Done' ? result.value : result.error.$
  }
  // Alternate valid ECDSA encoding of the first signature with S replaced by n-S.
  const n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n
  const highS = (n - 0x2fc3bdf0b17e0709bf447298416fa22576b297447b3695be2fa27bc26c086b44n).toString(16)
  const malleated = bytes('3045022067020fd8a79668a8daab6b62ad85f0fed727dac52f6a6f86aad1893cb6eed198022100' + highS)
  return [
    ['sign-digest', digest(first), firstDigest],
    ['authorise-digest', digest(second), secondDigest],
    ['signed-step', verify(first, firstKey, firstSig), true],
    ['signed-authorisation', verify(second), true],
    ['moved-digest', digest(moved), 'af6097f2dd4c7055176ff38aed34d99562ab2bf780997d1eeca2b5e49765a92b'],
    ['moved-signature', verify(moved), false],
    ['wrong-key', verify(second, firstKey), false],
    ['other-documents', verify({ ...second, docs_root: bytes(secondDigest) }), false],
    ['other-party', verify({ ...second, party_id: 1 }), false],
    ['bad-party-width', digest({ ...second, party_id: 65536 }), 'Invalid'],
    ['bad-step-type', digest({ ...second, step_type: 0 }), 'Invalid'],
    ['missing-origin', digest({ ...second, origin: list([]) }), 'Invalid'],
    ['bad-field-width', digest({ ...second, fields_hash: list([0]) }), 'Invalid'],
    ['bad-evidence-byte', digest({ ...second, evidence_hash: list(Array(32).fill(256)) }), 'Invalid'],
    ['high-s', verify(first, firstKey, malleated), 'Invalid'],
  ]
}
