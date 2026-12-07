import vectors from './recovery_vectors.json' with { type: 'json' }

// BRC-157 supplies the mnemonic and expected entropy. The BRC-140 example
// was interpolated independently with BigInt and checked by Node/OpenSSL.
export function recoveryByteCases(bend, { list, items }) {
  const { mnemonic, publishedShares, fallback } = vectors
  const bytes = hex => list(Buffer.from(hex, 'hex'))
  const width = n => n == null ? { $: 'None' } : { $: 'Some', value: n }
  const hex = xs => Buffer.from(items(xs)).toString('hex')
  const check = data => bend.entropy_decision_str(bend.entropy_decision(list(data)))
  const error = result => result.error?.reason?.$ ?? result.error?.$
  const summarize = result => result.$ === 'Done'
    ? [hex(result.value.entropy), hex(result.value.entropy_key)]
    : error(result)
  const importWords = words => summarize(bend.import_mnemonic(list(words)))
  const recover = (vector, length, tag = vector.tag, key = vector.key) =>
    summarize(bend.recover_entropy(tag, bytes(key), width(length)))
  const replay = (vector, length) => {
    const restored = bend.recover_mnemonic(vector.tag, bytes(vector.key), width(length))
    return restored.$ === 'Done' ? items(restored.value) : error(restored)
  }
  const n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n
  const keyBytes = n => Buffer.from(n.toString(16).padStart(64, '0'), 'hex')
  const tamperedKey = (BigInt('0x' + publishedShares.key) ^ 1n).toString(16).padStart(64, '0')

  return [
    ['entropy-checked-shorter-width', check(Buffer.alloc(16, 0x7f)), 'valid'],
    ['entropy-checked-max-scalar', check(keyBytes(n - 1n)), 'valid'],
    ['entropy-rejects-order', check(keyBytes(n)), 'invalid:scalar-range'],
    ['entropy-rejects-above-order', check(keyBytes(n + 1n)), 'invalid:scalar-range'],
    ['entropy-rejects-zero-bytes', check(Buffer.alloc(32)), 'invalid:zero'],
    ['entropy-rejects-nonbyte', check([256, ...Buffer.alloc(31, 1)]), 'invalid:byte'],
    ['entropy-rejects-unsafe-short-length', check(Buffer.alloc(15, 1)), 'invalid:length'],
    ['entropy-rejects-oversized', check(Buffer.alloc(6000, 1)), 'invalid:length'],
    ['mnemonic-pinned-import', importWords(mnemonic.words), [mnemonic.entropy, mnemonic.key]],
    ['mnemonic-rejects-zero-after-checksum', importWords([...Array(11).fill('abandon'), 'about']), 'EntropyZero'],
    ['mnemonic-rejects-bad-checksum', importWords(Array(12).fill('abandon')), 'BadChecksum'],
    ['mnemonic-rejects-unknown-word', importWords(['out-of-wordlist', ...mnemonic.words.slice(1)]), 'UnknownWord'],
    ['mnemonic-rejects-excess-words', importWords(Array(25).fill('abandon')), 'WrongWordCount'],
    ['shares-published-reconstruction', recover(publishedShares, 32), [publishedShares.key, publishedShares.key]],
    ['shares-rejects-tampered-reconstruction', recover(publishedShares, 32, publishedShares.tag, tamperedKey), 'IntegrityMismatch'],
    ['shares-rejects-tampered-tag', recover(publishedShares, 32, '00000000'), 'IntegrityMismatch'],
    ['shares-rejects-malformed-tag', recover(publishedShares, 32, '2f904d4z'), 'InvalidIntegrityTag'],
    ['shares-rejects-uppercase-tag', recover(publishedShares, 32, publishedShares.tag.toUpperCase()), 'InvalidIntegrityTag'],
    ['shares-rejects-short-key', recover(mnemonic, 16, mnemonic.tag, mnemonic.entropy), 'EntropyLength'],
    ['shares-rejects-trimming-nonzero', recover(publishedShares, 16), 'InvalidEntropyWidth'],
    ['shares-rejects-invalid-recorded-width', recover(mnemonic, 17), 'InvalidEntropyWidth'],
    ['shares-honors-recorded-width', recover(mnemonic, 20), [mnemonic.key.slice(24), mnemonic.key]],
    ['shares-fallback-three-zeros', recover(fallback[0]), [fallback[0].key, fallback[0].key]],
    ['shares-fallback-four-zeros', recover(fallback[1]), [fallback[1].key.slice(8), fallback[1].key]],
    ['mnemonic-pinned-replay-recorded', replay(mnemonic, 16), mnemonic.words],
    ['mnemonic-pinned-replay-fallback', replay(mnemonic), mnemonic.words],
  ]
}
