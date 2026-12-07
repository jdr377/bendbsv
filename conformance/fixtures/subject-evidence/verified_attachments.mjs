import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { chainView, packagePolicy } from '../graph-sync/mined_output.mjs'

// The repository's independent Python SPV oracle generated this signed
// three-transaction chain. Replace the Atomic envelope with the BRC markers.
export function subjectCases(bend, api) {
  const { list, u64 } = api
  const rows = readFileSync(new URL('../spv-package/fixtures.jsonl', import.meta.url), 'utf8')
    .trim().split(/\r?\n/).map(JSON.parse)
  const fixture = id => rows.find(row => row.id === id)
  const v2 = fixture('spv-multi-hop-atomic-v2')
  const atomic = Buffer.from(v2.bytes, 'hex')
  const good = atomic.subarray(36)
  const id = atomic.subarray(4, 36)
  const v1 = Buffer.from(fixture('spv-multi-hop-atomic-v1').bytes, 'hex').subarray(36)
  const bad = Buffer.from(fixture('spv-script-first-input-invalid').bytes, 'hex')
  const header = Buffer.from(v2.view.headers_hex[0], 'hex')
  const anchor = Buffer.from(v2.view.anchor.id, 'hex')
  const digest = b => createHash('sha256').update(b).digest()
  const txid = raw => digest(digest(raw))
  const middle = good.subarray(203, 635)
  if (!txid(middle).equals(atomic.subarray(-243, -211))) throw Error('unexpected middle transaction')
  const view = trust => chainView(header, trust, Number(v2.view.base_height), api)
  const policy = packagePolicy(u64)
  const subject = (wanted, body) => Buffer.concat([Buffer.from('5709beef', 'hex'), wanted, body])
  const outpoint = (wanted, vout, body) => {
    const idx = Buffer.alloc(4)
    idx.writeUInt32LE(vout)
    return Buffer.concat([Buffer.from('16a7beef', 'hex'), wanted, idx, body])
  }
  const verify = (wire, trust = anchor) => bend.verify_subject_beef(list(wire), view(trust), policy)
  const verifyOut = wire => bend.verify_outpoint_beef(list(wire), view(anchor), policy)
  function outcome(result) {
    if (result.$ === 'Done') return result.value.$
    const err = result.error
    return err.error ? err.$ + '/' + err.error.$ : err.$
  }
  // These oracle transactions use one-byte input/output counts and script lengths.
  function firstOutput(raw) {
    let offset = 5
    for (let i = 0; i < raw[4]; i++) offset += 41 + raw[offset + 36]
    offset += 1
    const amount = raw.subarray(offset, offset + 8)
    const script = raw.subarray(offset + 9, offset + 9 + raw[offset + 8])
    return { $: 'TxOutBytes', satoshis: list(amount), script_pubkey: list(script) }
  }
  function verifiedFirstOutput(wire) {
    const result = verify(wire)
    return result.$ === 'Done' ? result.value.outputs.head : outcome(result)
  }
  const rawLeaf = atomic.subarray(-248)
  const expectedOut = { $: 'Done', value: firstOutput(rawLeaf) }
  const missing = Buffer.alloc(32, 99)
  const txidOnly = Buffer.concat([good.subarray(0, 78), Buffer.from([1, 2]), id])
  // BRC-237 "Signature" publishes this BRC-77 wire serialization over S1.
  const canonical = readFileSync(new URL('./contract_fixtures.jsonl', import.meta.url), 'utf8')
    .trim().split(/\r?\n/).map(JSON.parse).find(row => row.id === 'se-s1-emit-ok').expected.value
  const signature = Buffer.from('4242330103fb1aaf51797cd0551feeeacb42dfd98be2bbcd072e6d9445d3a2620b103c3adc00571fc1f4ed6fafc9cfaa07f77e12149cd95a29f5981bb4633f6f39e47397df193045022100d6baa4f0054d9235a8f9fcdd059c83b7360f4a058e0bc397796c466323c2434a02207733ce0babc4ec3cd64200ff2843428939f0a62eb18d6b27b0b1c84b2f147ba9', 'hex')
  const statement = Buffer.from(canonical, 'utf8')
  function statementSigner(message, sig = signature) {
    const result = bend.verify_statement_signature(list(message), list(sig), list([]))
    return result.$ === 'Done' ? Buffer.from(api.items(result.value.envelope.signer)).toString('hex') : outcome(result)
  }
  return [
    ['verify-s1-signature', statementSigner(statement), '03fb1aaf51797cd0551feeeacb42dfd98be2bbcd072e6d9445d3a2620b103c3adc'],
    ['verify-r3-whitespace', statementSigner(Buffer.from(canonical.replace('{\"anchors\":', '{\"anchors\": '))), 'SignatureFailure/BadSignature'],
    ['verify-s1-nonbyte', statementSigner([256, ...statement.subarray(1)]), 'BadStatementBytes'],
    ['verify-s1-short-signature', statementSigner(statement, signature.subarray(0, 8)), 'SignatureFailure/ShortInput'],
    ['verify-subject', outcome(verify(subject(id, good))), 'TransactionBytes'],
    ['verify-subject-bag-with-descendant', verifiedFirstOutput(subject(txid(middle), good)), firstOutput(middle)],
    ['verify-outpoint-v2', verifyOut(outpoint(id, 0, good)), expectedOut],
    ['verify-outpoint-v1', verifyOut(outpoint(id, 0, v1)), expectedOut],
    ['subject-v1-rejected', outcome(verify(subject(id, v1))), 'EnvelopeFailure/UnsupportedBody'],
    ['subject-missing', outcome(verify(subject(missing, good))), 'SubjectMissing'],
    ['subject-txid-only', outcome(verify(subject(id, txidOnly))), 'SubjectMissing'],
    ['outpoint-missing', outcome(verifyOut(outpoint(id, 1, good))), 'OutputMissing'],
    ['outpoint-max-index', outcome(verifyOut(outpoint(id, 0xffffffff, good))), 'OutputMissing'],
    ['subject-unanchored', outcome(verify(subject(id, good), null)), 'PackageFailure/UntrustedAnchor'],
    ['subject-invalid-script', outcome(verify(subject(bad.subarray(4, 36), bad.subarray(36)))).startsWith('PackageFailure/'), true],
    ['subject-trailing', outcome(verify(subject(id, Buffer.concat([good, Buffer.from([0])])))), 'PackageFailure/WireFailure'],
    ['subject-invalid-byte', outcome(verify([256, ...subject(id, good).subarray(1)])), 'EnvelopeFailure/BadBytes'],
  ]
}
