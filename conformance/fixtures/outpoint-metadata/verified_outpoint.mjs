import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { chainView, packagePolicy } from '../graph-sync/mined_output.mjs'
import { paymentFixture } from '../private-overlays/verified_funding.mjs'

const digest = bytes => createHash('sha256').update(createHash('sha256').update(bytes).digest()).digest()

function output(amount, script) {
  const amountLE = Buffer.alloc(8)
  amountLE.writeBigUInt64LE(BigInt(amount))
  return Buffer.concat([amountLE, Buffer.of(script.length), script])
}

export function brc36Cases(bend, { list, items, u64 }) {
  const first = Buffer.of(0x51)
  const second = Buffer.of(0x52)
  const outputs = [output(1000, first), output(1000, second), output(0, Buffer.alloc(0))]
  const ordinary = paymentFixture(outputs)
  const badSpend = paymentFixture(outputs, Buffer.of(0, 0x69))
  const rows = readFileSync(new URL('../wire/fixtures.jsonl', import.meta.url), 'utf8').trim().split(/\r?\n/).map(JSON.parse)
  const genesis = rows.find(row => row.id === 'tsc-root-genesis-full-tx-singleton')
  const proof = Buffer.from(genesis.args[0], 'hex')
  const raw = proof.subarray(3, 3 + proof[2])
  const header = proof.subarray(3 + raw.length, -1)
  const id = digest(raw)
  if (header.length !== 80 || id.toString('hex') !== genesis.expected.value ||
      !header.subarray(36, 68).equals(id)) throw Error('invalid pinned genesis fixture')
  const mined = Buffer.concat([Buffer.of(1, 1, 1, 1), id,
    Buffer.of(2, 0, 190, 239, 1, 0, 1, 1, 0, 2), id, Buffer.of(1, 1, 0), raw])
  const genesisScript = raw.subarray(raw.length - 71, raw.length - 4)

  function check({ tx = ordinary, wire = tx.v2, txid = tx.id, vout = 1, satoshis = 1000,
    script = second, anchor = tx.anchor, height = 100 } = {}) {
    const claim = { $: 'OutpointClaim', outpoint: { $: 'Outpoint', txid: list(txid), vout },
      satoshis: u64(satoshis),
      locking_script: script === null ? { $: 'None' } : { $: 'Some', value: list(script) } }
    const result = bend.verify_outpoint_evidence(claim, list(wire),
      chainView(tx.header, anchor, height, { list, u64 }), packagePolicy(u64))
    if (result.$ === 'Fail') {
      const tags = []
      for (let error = result.error; error; error = error.error) tags.push(error.$)
      return tags.slice(0, 2).join('/')
    }
    const value = result.value
    return [value.$, Buffer.from(items(value.outpoint.txid)).toString('hex'), value.outpoint.vout,
      value.satoshis.lo, value.satoshis.hi, Buffer.from(items(value.locking_script)).toString('hex')]
  }
  const expected = (txid, vout, amount, script) => [
    'VerifiedOutpoint', txid.toString('hex'), vout, amount >>> 0, Math.floor(amount / 2 ** 32), script.toString('hex'),
  ]
  const good = expected(ordinary.id, 1, 1000, second)
  const txidOnly = Buffer.concat([Buffer.of(1, 1, 1, 1), ordinary.id,
    Buffer.of(2, 0, 190, 239, 0, 1, 2), ordinary.id])
  return [
    ['outpoint-atomic-v2', check(), good],
    ['outpoint-atomic-v1', check({ wire: ordinary.v1 }), good],
    ['outpoint-script-omitted', check({ script: null }), good],
    ['outpoint-zero-value-empty-script', check({ vout: 2, satoshis: 0, script: Buffer.alloc(0) }),
      expected(ordinary.id, 2, 0, Buffer.alloc(0))],
    ['outpoint-mined-genesis', check({ tx: { header, id, anchor: digest(header) }, vout: 0, wire: mined,
      satoshis: 5000000000, script: genesisScript, height: 0 }), expected(id, 0, 5000000000, genesisScript)],
    ['outpoint-subject-mismatch-parent-present', check({ txid: ordinary.parent }), 'OutpointEvidenceWrongSubject'],
    ['outpoint-subject-mismatch-byte-order', check({ txid: Buffer.from(ordinary.id).reverse() }), 'OutpointEvidenceWrongSubject'],
    ['outpoint-vout-past-end', check({ vout: 3 }), 'OutpointEvidenceMissingOutput'],
    ['outpoint-vout-u32-max', check({ vout: 0xffffffff }), 'OutpointEvidenceMissingOutput'],
    ['outpoint-equal-amount-wrong-output-script', check({ vout: 0 }), 'OutpointEvidenceWrongScript'],
    ['outpoint-amount-mismatch', check({ satoshis: 999 }), 'OutpointEvidenceWrongSatoshis'],
    ['outpoint-nonbyte-txid', check({ txid: [256, ...ordinary.id.subarray(1)] }), 'OutpointEvidenceBadClaim'],
    ['outpoint-short-txid', check({ txid: ordinary.id.subarray(1) }), 'OutpointEvidenceBadClaim'],
    ['outpoint-nonbyte-claimed-script', check({ script: [256] }), 'OutpointEvidenceBadClaim'],
    ['outpoint-nonbyte-beef', check({ wire: [256, ...ordinary.v2.subarray(1)] }), 'OutpointEvidenceBadBytes'],
    ['outpoint-ordinary-beef-rejected', check({ wire: ordinary.v2.subarray(36) }), 'OutpointEvidencePackage/AtomicFailure'],
    ['outpoint-txid-only-does-not-prove-output', check({ wire: txidOnly }), 'OutpointEvidencePackage/MissingParentOutput'],
    ['outpoint-untrusted-anchor', check({ anchor: null }), 'OutpointEvidencePackage/UntrustedAnchor'],
    ['outpoint-ancestry-rejects-failed-script', check({ tx: badSpend }), 'OutpointEvidencePackage/ScriptInvalid'],
  ]
}
