import { createHash, createHmac, createECDH } from 'node:crypto'
import vectors from './recovery_vectors.json' with { type: 'json' }

// Independent BRC-140 dealer. BigInt over p, OpenSSL for HMAC and compressed SEC.
// The public, deterministic test tape must never be used for real backups.
const p = (1n << 256n) - (1n << 32n) - 977n
const base58 = n => {
  let s = ''
  do {
    s = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'[Number(n % 58n)] + s
    n /= 58n
  } while (n)
  return s
}
const integer = b => BigInt('0x' + b.toString('hex')) % p
function inverse(n) {
  let a = 1n
  for (let i = p - 2n; i; i >>= 1n) {
    if (i & 1n) a = a * n % p
    n = n * n % p
  }
  return a
}
function reference(key, seed, tape) {
  const curve = createECDH('secp256k1')
  curve.setPrivateKey(key)
  const hash = createHash('sha256').update(curve.getPublicKey(null, 'compressed')).digest()
  const tag = createHash('ripemd160').update(hash).digest('hex').slice(0, 8)
  const [a, b, c, d] = tape.map(integer)
  const points = [[0n,integer(key)],[a,b],[c,d]]
  return tape.slice(4).map((block, i) => {
    const x = integer(createHmac('sha512', seed).update(Buffer.from([i,0])).update(block).digest())
    const y = points.reduce((sum, [u,v]) => sum + points.reduce((term,[w]) =>
      u === w ? term : term * (x-w) * inverse(u-w) % p, v), 0n)
    return [base58(x),base58((y % p + p) % p),3,tag].join('.')
  })
}

export function thresholdCases(b, { list, items }) {
  const { key, shares } = vectors.publishedShares
  const secret = Buffer.from(key, 'hex')
  const seed = Buffer.from(Array.from({length:64}, (_,i) => i))
  const tape = Array.from({length:9}, (_,i) => createHash('sha256').update('brc140-' + i).digest())
  tape[1] = Buffer.alloc(32, 255) // exercise reduction mod p before interpolation
  const expected = reference(secret, seed, tape)
  function generate(n, m, blocks = tape, k = secret) {
    const r = b.split_shares(list(k), n, m, list(seed), list(blocks.map(a => list(a))))
    return r.$ === 'Done' ? items(r.value) : r.error.$
  }
  const restore = texts => {
    const r = b.reconstruct_shares(list(texts))
    return r.$ === 'Done' ? Buffer.from(items(r.value)).toString('hex') : r.error.$
  }
  const made = generate(3,5)
  const rows = [['threshold-dealer', made, expected], ['threshold-published', restore(shares), key]]
  for (let i = 0; i < 3; i++) for (let j = i+1; j < 4; j++) for (let k = j+1; k < 5; k++) {
    rows.push(['threshold-subset-' + i+j+k, restore([made[k], made[j], made[i]]), key])
  }
  const [x,y,z] = shares
  const badTag = s => s.slice(0,-8) + '12345678'
  const partsZ = z.split('.')
  const tamperedY = [partsZ[0], partsZ[1].slice(0, -1) + (partsZ[1].endsWith('2') ? '3' : '2'), partsZ[2], partsZ[3]].join('.')
  // BRC-157 worked example: 12-word padded entropyKey -> 2-of-3 BRC-140 shares -> exact 12 words
  const ent157Key = Buffer.from(vectors.mnemonic.key, 'hex')
  const ent157Shares = generate(2, 3, tape.slice(0, 5), ent157Key)
  const ent157Roundtrip = Array.isArray(ent157Shares) && ent157Shares.length === 3
    ? [[0, 1], [0, 2], [1, 2]].every(([a, c]) => {
        const rec = b.reconstruct_shares(list([ent157Shares[a], ent157Shares[c]]))
        if (rec.$ !== 'Done') return false
        const wRec = b.recover_mnemonic(vectors.mnemonic.tag, rec.value, { $: 'Some', value: 16 })
        const wFb = b.recover_mnemonic(vectors.mnemonic.tag, rec.value, { $: 'None' })
        return wRec.$ === 'Done' && wFb.$ === 'Done'
          && JSON.stringify(items(wRec.value)) === JSON.stringify(vectors.mnemonic.words)
          && JSON.stringify(items(wFb.value)) === JSON.stringify(vectors.mnemonic.words)
      })
    : false
  return [...rows,
    ['threshold-extra', restore([...shares,expected[0]]), key],
    ['threshold-tampered-y', restore([x, y, tamperedY]), 'WrongIntegrity'],
    ['threshold-brc157-12word-roundtrip', ent157Roundtrip, true],
    ['threshold-short', restore([x,y]), 'TooFewShares'],
    ['threshold-duplicate', restore([x,y,x]), 'RepeatedCoordinate'],
    ['threshold-mixed', restore([x,y,badTag(z)]), 'MixedShares'],
    ['threshold-wrong-n', restore([...shares,z.replace('.3.', '.2.')]), 'MixedShares'],
    ['threshold-wrong-tag', restore(shares.map(badTag)), 'WrongIntegrity'],
    ['threshold-zero-x', restore([x.replace(/^[^.]+/, '1'),y,z]), 'RepeatedCoordinate'],
    ['threshold-invalid', ['1'+x,x+'.',x.replace(/^[^.]+/, base58(p)),x.replace(/\.[^.]+\./, '.'+base58(p)+'.'),x.replace('.3.','.03.')].map(s => restore([s,y,z])), Array(5).fill('InvalidShare')],
    ['threshold-bad-count', [generate(1,2),generate(4,3),generate(2,257)], ['InvalidThreshold','InvalidThreshold','ShareResourceLimit']],
    ['threshold-bad-secret', generate(3,5,tape,Buffer.alloc(32)), 'InvalidSecret'],
    ['threshold-short-tape', generate(3,5,tape.slice(0,6)), 'InvalidRandomness'],
    ['threshold-repeated-knot', generate(3,5,[tape[0],tape[1],...tape]), 'InvalidRandomness'],
  ]
}

// End-to-end boundary check using public test scalar 1. This checks the
// transport codec only. TKQR1 supplies no confidentiality for backup shares.
export function shareTransport(recovery, qr, { list, items }) {
  const key = Buffer.alloc(32)
  key[31] = 1
  const tape = Array.from({ length: 5 }, (_, i) => list(createHash('sha256').update('transport-' + i).digest()))
  const split = recovery.split_shares(list(key), 2, 3, list(Buffer.alloc(64, 42)), list(tape))
  const shares = items(split.value)
  if (shares.length !== 3) throw Error('unexpected backup count')
  const packets = shares.map(s => items(qr.encode_frames(list(Buffer.from(s)), 1).value))
  function scan(frames) {
    let collector = qr.collector_new()
    for (const frame of frames) {
      const parsed = qr.parse_frame(frame)
      if (parsed.$ !== 'Done') return parsed.error.$
      const step = qr.collect_add(collector, parsed.value)
      if (step.$ !== 'Done') return step.error.$
      collector = step.value
    }
    const result = qr.collect_finalize(collector)
    return result.$ === 'Done' ? Buffer.from(items(result.value)).toString('ascii') : result.error.$
  }
  if (scan(packets[0].slice(1)) !== 'MissingSlots') throw Error('accepted incomplete backup')
  if (scan([packets[0][0], ...packets[1]]) !== 'TagMismatch') throw Error('accepted mixed backup')
  const scanned = packets.map(frames => scan([frames[0], ...frames.slice().reverse()]))
  if (scanned.some((s, i) => s !== shares[i])) throw Error('backup changed during transport')
  for (const [a,b] of [[0,1],[0,2],[1,2]]) {
    const result = recovery.reconstruct_shares(list([scanned[a], scanned[b]]))
    if (result.$ !== 'Done' || !key.equals(Buffer.from(items(result.value)))) throw Error('transported quorum failed')
  }
}
