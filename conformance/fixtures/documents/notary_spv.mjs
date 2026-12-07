import { createHash, ECDH } from 'node:crypto'
import { chainView } from '../graph-sync/mined_output.mjs'
import { mineHeader } from '../overlay-sessions/release_evidence.mjs'

const ascii = text => Buffer.from(text, 'ascii')
const hex = text => Buffer.from(text, 'hex')
const sha = bytes => createHash('sha256').update(bytes).digest()
const hash256 = bytes => sha(sha(bytes))
const display = bytes => Buffer.from(bytes).reverse()
const algorithm = 'ECDSA-secp256k1'
const hashAlgorithm = 'SHA-256'
const created = 1767225600

// The payload, key, raw signature and integrity root come from BRC-220's
// direct certificate example. Node independently constructs the transcript,
// record output, raw transaction and synthetic header/Merkle paths.
const payload = hex('97ef50e782e55cfbfbfb0c6199b96837836b7f7b0fcae76f79a65e2466dc596b')
const publicKey = hex('02375ac16df62a74475844721d6a180927f29314c3455eaa699f7dcf5237c36e52')
const rawSig = hex('e65171edb82a702a8390fb90f005ba3d4e174ab945ab0bcaf5f1f8d18c3547426ca419ea252b142e863d2eeebdfc787a624bed5a06d23a671959b07b5cb12ba3')
const publishedRoot = '1b34fbeb640e63b366751a279aa749e4f279cfb7e1add1a96150d7fd7c2ff05d'
const curveOrder = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n

function notaryHash(message, key, signature, time) {
  const lp = bytes => {
    const len = Buffer.alloc(4)
    len.writeUInt32BE(bytes.length)
    return Buffer.concat([len, bytes])
  }
  const timestamp = Buffer.alloc(8)
  timestamp.writeBigUInt64BE(BigInt(time))
  return sha(Buffer.concat([
    lp(ascii('NotaryHash/1.0')), Buffer.from([1]), lp(ascii(algorithm)), lp(ascii(hashAlgorithm)),
    lp(message), lp(key), lp(signature), timestamp,
  ]))
}

function encodeRecord(mode, digest, proofHash, key, signature) {
  const fields = [ascii('NOTARYHASH'), Buffer.from([1]), Buffer.from([mode]), ascii(algorithm), ascii(hashAlgorithm),
    digest, proofHash, mode ? sha(key) : key, mode ? sha(signature) : signature]
  return Buffer.concat([Buffer.from([0, 0x6a]), ...fields.flatMap(bytes => [Buffer.from([bytes.length]), bytes])])
}

function coinbase(script) {
  return Buffer.concat([
    hex('0100000001'), Buffer.alloc(32), hex('ffffffff025101ffffffff01'), Buffer.alloc(8),
    Buffer.from([script.length]), script, Buffer.alloc(4),
  ])
}

export function notaryCases(bend, { list, items, u64 }) {
  const none = { $: 'None' }
  const some = value => ({ $: 'Some', value })
  const height = 17
  const blockTime = created + 600
  const otherLeaf = hash256(coinbase(hex('51')))
  const createView = (header, anchor = hash256(header)) => chainView(header, anchor, height, { list, u64 })
  const tsc = (position, nodes) => ({ $: 'NotaryTsc', index: u64(position), nodes: list(nodes) })
  const tscHash = bytes => ({ $: 'TscHash', hash: list(bytes) })
  const bump = (id, blockHeight = height) =>
    ({ $: 'NotaryBump', bytes: list(Buffer.concat([Buffer.from([blockHeight, 1, 1, 0, 2]), id])) })
  function build({ mode = 0, digest = payload, key = publicKey, signature = rawSig, time = created,
    record = encodeRecord, secondLeaf = false } = {}) {
    const proofHash = notaryHash(digest, key, signature, time)
    const rawTx = coinbase(record(mode, digest, proofHash, key, signature))
    const id = hash256(rawTx)
    const root = secondLeaf ? hash256(Buffer.concat([otherLeaf, id])) : id
    const header = mineHeader(Buffer.alloc(32), root, blockTime)
    const certificate = {
      $: 'NotaryCertificate', protocol: 'NotaryHash', version: '1.0', mode: { $: mode ? 'NotaryHybrid' : 'NotaryFull' },
      algorithm, hash_algorithm: hashAlgorithm, payload_hash: list(digest), public_key: list(key),
      signature: list(signature), proof_hash: list(proofHash), created_at: u64(time),
      anchor: {
        $: 'NotaryDirect', network: 'bsv-mainnet', txid: list(display(id)), vout: 0,
        height: some(u64(height)), block_time: some(blockTime),
      },
    }
    const proof = secondLeaf ? tsc(1, [tscHash(otherLeaf)]) : bump(id)
    const evidence = { $: 'NotarySpv', raw_tx: list(rawTx), block_hash: list(display(hash256(header))), height: u64(height), proof }
    return { certificate, evidence, id, header, view: createView(header) }
  }
  function verify({ certificate, evidence, view }) {
    const result = bend.spv_check(evidence ? some(evidence) : none, certificate, view)
    return result.$ === 'Done' ? result.value : result.error.why
  }

  if (notaryHash(payload, publicKey, rawSig, created).toString('hex') !== publishedRoot) {
    throw Error('published BRC-220 integrity root disagrees with Node transcript')
  }
  const rawR = rawSig.subarray(0, 32)
  const originalS = BigInt('0x' + rawSig.subarray(32).toString('hex'))
  const highS = originalS > curveOrder / 2n ? originalS : curveOrder - originalS
  const highSig = hex('3046022100' + rawR.toString('hex') + '022100' + highS.toString(16).padStart(64, '0'))
  const uncompressed = ECDH.convertKey(publicKey, 'secp256k1', undefined, undefined, 'uncompressed')
  const example = build()
  const hybrid = build({ mode: 1, key: uncompressed, signature: highSig, secondLeaf: true })
  const document = bend.sample_document_valid()
  const consent = bend.sample_consent_valid()
  const withCertificate = changes => verify({ ...example, certificate: { ...example.certificate, ...changes } })
  const withAnchor = changes => withCertificate({ anchor: { ...example.certificate.anchor, ...changes } })
  const withEvidence = changes => verify({ ...example, evidence: { ...example.evidence, ...changes } })

  return [
    ['notary-full-bump', verify(example), blockTime],
    ['notary-hybrid-tsc-high-s', verify(hybrid), blockTime],
    ['notary-tsc-singleton', withEvidence({ proof: tsc(0, []) }), blockTime],
    ['notary-tsc-wrong-side', verify({ ...hybrid, evidence: { ...hybrid.evidence, proof: tsc(0, [tscHash(otherLeaf)]) } }), 'invalid NotaryHash header chain or proof of work'],
    ['notary-no-advisory-block-fields', withAnchor({ height: none, block_time: none }), blockTime],
    ['notary-missing-spv', verify({ ...example, evidence: null }), 'NotaryHash SPV evidence missing'],
    ['notary-unsupported-version', withCertificate({ version: '2.0' }), 'NotaryHash version or signature algorithm unsupported'],
    ['notary-unsupported-signature-algorithm', withCertificate({ algorithm: 'ML-DSA-44' }), 'NotaryHash version or signature algorithm unsupported'],
    ['notary-unknown-protocol', withCertificate({ protocol: 'Other' }), 'invalid NotaryHash protocol or hash algorithm'],
    ['notary-wrong-hash-algorithm', withCertificate({ hash_algorithm: 'SHA-512' }), 'invalid NotaryHash protocol or hash algorithm'],
    ['notary-nonbyte-key', withCertificate({ public_key: list([256, ...publicKey.subarray(1)]) }), 'invalid NotaryHash certificate bytes'],
    ['notary-created-at-changed', withCertificate({ created_at: u64(created + 1) }), 'NotaryHash proof hash mismatch'],
    ['notary-created-at-recommitted', withCertificate({
      created_at: u64(created + 1), proof_hash: list(notaryHash(payload, publicKey, rawSig, created + 1)),
    }), 'NotaryHash transaction ID or output mismatch'],
    ['notary-rehashed-payload', verify(build({ digest: sha(payload) })), 'NotaryHash payload signature mismatch'],
    ['notary-batch-unsupported', withCertificate({ anchor: { $: 'NotaryBatch' } }), 'NotaryHash batch anchor unsupported'],
    ['notary-wrong-txid-endianness', withAnchor({ txid: list(example.id) }), 'NotaryHash transaction ID or output mismatch'],
    ['notary-wrong-vout', withAnchor({ vout: 1 }), 'NotaryHash transaction ID or output mismatch'],
    ['notary-wrong-mode', withCertificate({ mode: { $: 'NotaryHybrid' } }), 'NotaryHash transaction ID or output mismatch'],
    ['notary-mutable-record', verify(build({ record: (...args) => Buffer.concat([encodeRecord(...args), hex('0100')]) })), 'NotaryHash transaction ID or output mismatch'],
    ['notary-raw-transaction-trailing', withEvidence({ raw_tx: list([...items(example.evidence.raw_tx), 0]) }), 'invalid NotaryHash anchoring transaction'],
    ['notary-wrong-block-hash-endianness', withEvidence({ block_hash: list(hash256(example.header)) }), 'NotaryHash block hash or time mismatch'],
    ['notary-wrong-block-time', withAnchor({ block_time: some(blockTime + 1) }), 'NotaryHash block hash or time mismatch'],
    ['notary-wrong-certificate-height', withAnchor({ height: some(u64(height + 1)) }), 'invalid NotaryHash anchor fields'],
    ['notary-wrong-merkle-height', withEvidence({ proof: bump(example.id, height + 1) }), 'NotaryHash Merkle path omits the transaction or has the wrong height'],
    ['notary-other-proven-transaction', withEvidence({ proof: bump(otherLeaf) }), 'NotaryHash Merkle path omits the transaction or has the wrong height'],
    ['notary-no-trusted-header', verify({ ...example, view: createView(example.header, null) }), 'NotaryHash requires a trusted chain anchor'],
    ['notary-wrong-trusted-header', verify({ ...example, view: createView(example.header, Buffer.alloc(32)) }), 'NotaryHash chain does not match its trusted anchor'],
    ['notary-unsupported-merkle-format', withEvidence({ proof: { $: 'UnsupportedNotaryProof' } }), 'NotaryHash SPV proof format unsupported'],
    ['document-nonbyte-id', bend.document_hash_valid({ ...document, doc_id: list([256]) }), false],
    ['consent-nonbyte-spv-payload', bend.consent_envelope_valid({ ...consent, spv_cert_payload: list([256]) }), false],
  ]
}
