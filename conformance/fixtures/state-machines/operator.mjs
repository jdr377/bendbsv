import { createHash } from 'node:crypto'

// RFC6979 DER signatures produced with the independent Python arithmetic in
// spv-package/generate_fixtures.py, scalar 1. The fixture constructs both
// the ForkID preimage and the wire transaction independently of Bend.
export function operatorCases(bend, { list, u64 }) {
  const hex = text => Buffer.from(text, 'hex')
  const cat = (...parts) => Buffer.concat(parts)
  const byte = n => Buffer.from([n])
  const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b }
  const le64 = n => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b }
  const sha = b => createHash('sha256').update(b).digest()
  const hash = b => sha(sha(b))
  const sized = b => cat(b.length < 253 ? byte(b.length) : Buffer.from([253, b.length & 255, b.length >> 8]), b)
  const push = b => cat(b.length <= 75 ? byte(b.length) : Buffer.from([76, b.length]), b)
  const key = hex('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798')
  const id = Buffer.alloc(32, 19)
  const source = cat(hex('7521'), key, hex('ac'))
  const point = cat(id, u32(3)), sequence = u32(0xfffffffe)
  const output = (n, script) => cat(le64(n), sized(byte(script)))
  const signatures = ['304402205a5cea965dca66911ffacf81116c65b592aae567f35525b005a76eba594c91660220187d5c8f85823b420059b2462886a2d26f5d361d52a89164d5de9c789f7ed832c1', '3045022100dea48d39cb7180771a38ed2510699c930a18a52d52d075fb1c6e71b67db340fd0220710cb85c3376f1851eaf3af7378120ba52aa71e37d52183813e6058354b8116441', '3044022019a631709b5e1ead237ae2666e4b666ef4163fe2cf47da3655be1a50a106f656022058c87a42d7efe65c6476f7ed9ada04da3a708c058af4e5ceffe7d85109d2ee66c1', '30450221009429e1d6b09b5f0015d9570dc3e6657fb79ab1355f91a8cdb051b53c9ff2895802202b49a29f6fabc8df5847aad27670b4ada02f2b12e707e2a57f5a3e5799370d12c1'].map(hex)
  function transaction({ index = 0, value = 950, sponsored = false, scope, mutate = x => x, signature, thirdPush = false } = {}) {
    const sig = signature ?? signatures[index]
    const flag = scope ?? sig.at(-1)
    const outputs = cat(output(value, 81), sponsored ? output(5, 82) : Buffer.alloc(0))
    const preimage = cat(u32(2), flag & 128 ? Buffer.alloc(32) : hash(point),
      flag & 128 ? Buffer.alloc(32) : hash(sequence), point, sized(source),
      le64(1000), sequence, hash(outputs), u32(0), u32(flag))
    const unlocking = cat(push(sig), push(mutate(preimage)), thirdPush ? byte(81) : Buffer.alloc(0))
    const sponsor = cat(Buffer.alloc(32, 21), u32(1), byte(0), u32(0xffffffff))
    return cat(u32(2), byte(sponsored ? 2 : 1), point, sized(unlocking), sequence,
      sponsored ? sponsor : Buffer.alloc(0), byte(sponsored ? 2 : 1), outputs, u32(0))
  }
  const policy = { $: 'DriverPolicy', driver_key: list(key), txid: list(id), vout: 3,
    script_code: list(source), fuel: u64(1000), max_fee: u64(50), successor_script: list([81]) }
  function check(raw, overrides = {}) {
    const p = overrides === null ? { $: 'None' } : { $: 'Some', value: { ...policy, ...overrides } }
    const result = bend.delegated_op_valid(p, list(raw))
    return result.$ === 'Done' ? result.value : result.error.$
  }
  const tx = transaction()
  const flip = b => { const copy = Buffer.from(b); copy[5] ^= 1; return copy }
  const weak = Buffer.from(signatures[0]); weak[weak.length - 1] = 0xc2
  return [
    ['driver-advance', check(tx), true],
    ['driver-all-forkid', check(transaction({ index: 1 })), true],
    ['driver-sponsored-topup', check(transaction({ index: 2, value: 1050, sponsored: true })), true],
    ['driver-fee-floor', check(transaction({ index: 3, value: 949 })), 'Invalid'],
    ['driver-missing-policy', check(tx, null), 'MissingDependency'],
    ['driver-wrong-key', check(tx, { driver_key: list([3, ...key.subarray(1)]) }), false],
    ['driver-other-instance', check(tx, { txid: list(Buffer.alloc(32, 20)) }), 'Invalid'],
    ['driver-other-index', check(tx, { vout: 2 }), 'Invalid'],
    ['driver-other-successor', check(tx, { successor_script: list([82]) }), 'Invalid'],
    ['driver-source-script', check(tx, { script_code: list([81]) }), 'Invalid'],
    ['driver-source-fuel', check(tx, { fuel: u64(999) }), 'Invalid'],
    ['driver-changed-preimage', check(transaction({ mutate: flip })), 'Invalid'],
    ['driver-forged-signature', check(transaction({ signature: flip(signatures[0]) })), false],
    ['driver-weak-sighash', check(transaction({ signature: weak })), 'Invalid'],
    ['driver-extra-push', check(transaction({ thirdPush: true })), 'Invalid'],
    ['driver-malformed-der', check(transaction({ signature: hex('3000c1') })), 'Invalid'],
    ['driver-nonbyte', check([258, ...tx.subarray(1)]), 'Invalid'],
    ['driver-trailing-data', check([...tx, 0]), 'Invalid'],
  ]
}
