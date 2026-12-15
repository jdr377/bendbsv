#!/usr/bin/env node
/*
 * Wire/atomic driver for the retained wire regression fixtures.
 * Usage: node conformance/wire_driver.mjs <atomic_artifact.mjs> <ops_artifact.mjs> <atomic.jsonl> [pins.json]
 *
 * Host adapter limited to byte/constructor conversion and result comparison.
 * No cryptographic or consensus logic: the freshly compiled Bend libraries
 * compute everything (atomic verify path + BEEF V2 merge/extract path).
 */
import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { pathToFileURL, fileURLToPath } from 'node:url'
import { dirname, join, resolve } from 'node:path'

const [,, atomicArtifact, opsArtifact, atomicPath, pinsPath] = process.argv
if (!atomicArtifact || !opsArtifact || !atomicPath) {
  console.error('usage: node wire_driver.mjs <atomic_artifact.mjs> <ops_artifact.mjs> <atomic.jsonl> [pins.json]')
  process.exit(2)
}
const here = dirname(fileURLToPath(import.meta.url))
const repo = resolve(here, '..')
const pinsFile = pinsPath ? resolve(pinsPath) : join(repo, 'conformance', 'fixtures', 'wire', 'pins.json')
const pins = JSON.parse(readFileSync(pinsFile, 'utf8'))
const hexToBytes = (h) => (h === '' ? [] : Array.from({ length: h.length / 2 }, (_, i) => parseInt(h.substr(i * 2, 2), 16)))
const bytesToHex = (b) => b.map((x) => x.toString(16).padStart(2, '0')).join('')
const U32List = (bytes) => {
  let l = { $: 'Nil' }
  for (let i = bytes.length - 1; i >= 0; i--) l = { $: 'Con', head: bytes[i], tail: l }
  return l
}
const listToBytes = (l) => { const out = []; let cur = l; while (cur && cur.$ === 'Con') { out.push(cur.head); cur = cur.tail } return out }
const cons = (xs) => { let l = { $: 'Nil' }; for (let i = xs.length - 1; i >= 0; i--) l = { $: 'Con', head: xs[i], tail: l }; return l }
const u64 = (n) => ({ $: 'U64', lo: n >>> 0, hi: Math.floor(n / 4294967296) })
const P = (k) => hexToBytes(pins[k] ?? k)
const hRepeat = (b) => Array(32).fill(b)
const zeros32 = () => Array(32).fill(0)

const hash256 = (bytes) => {
  const inner = createHash('sha256').update(Buffer.from(bytes)).digest()
  return createHash('sha256').update(inner).digest()
}
const le = (n, w) => { const out = []; for (let i = 0; i < w; i++) { out.push(n & 0xff); n = Math.floor(n / 256) } return out }
const headerId = (h) => hash256(Buffer.concat([
  Buffer.from(le(h.version, 4)),
  Buffer.from(listToBytes(h.prev_block)),
  Buffer.from(listToBytes(h.merkle_root)),
  Buffer.from(le(h.timestamp, 4)),
  Buffer.from(le(h.bits, 4)),
  Buffer.from(le(h.nonce, 4)),
]))

const headerRecord = ({ version, prev_block, merkle_root, timestamp, bits, nonce }) => ({
  $: 'BlockHeader',
  version: version >>> 0,
  prev_block: U32List(prev_block),
  merkle_root: U32List(merkle_root),
  timestamp: timestamp >>> 0,
  bits: bits >>> 0,
  nonce: nonce >>> 0,
})
const h1 = () => headerRecord({ version: 1, prev_block: zeros32(), merkle_root: hRepeat(17), timestamp: 1763000000, bits: 504365055, nonce: 111 })
const h1u = () => headerRecord({ version: 1, prev_block: zeros32(), merkle_root: P('TXID_U'), timestamp: 1763000000, bits: 504365055, nonce: 111 })
const h2 = (prevId, root) => headerRecord({ version: 1, prev_block: Array.from(prevId), merkle_root: root, timestamp: 1763000060, bits: 504365055, nonce: 222 })
const h1d = (root) => headerRecord({ version: 1, prev_block: zeros32(), merkle_root: root, timestamp: 1763000000, bits: 504365055, nonce: 777 })

const mkAnchor = (height, idBytes) => ({ $: 'Anchor', anchor: { $: 'TrustedAnchor', height: u64(height), header_id: U32List(Array.from(idBytes)) } })
const mkViewArr = (anchor, baseHeight, headers) => {
  let l = { $: 'Nil' }
  for (let i = headers.length - 1; i >= 0; i--) l = { $: 'Con', head: headers[i], tail: l }
  return { $: 'ChainView', anchor, base_height: u64(baseHeight), headers: l }
}
const VIEWS = {
  full: (root = P('TXID_M')) => { const r = h1(); const id = headerId(r); return mkViewArr(mkAnchor(3000, id), 3000, [r, h2(id, root)]) },
  'no-anchor': (root = P('TXID_M')) => mkViewArr({ $: 'NoAnchor' }, 3000, [h1(), h2(headerId(h1()), root)]),
  u: () => mkViewArr(mkAnchor(3000, headerId(h1u())), 3000, [h1u()]),
  'untrusted-u': () => mkViewArr({ $: 'NoAnchor' }, 3000, [h1u()]),
  'bad-root': () => { const r = h1(); const id = headerId(r); return mkViewArr(mkAnchor(3000, id), 3000, [r, h2(id, hRepeat(19))]) },
  'bad-link': (root = P('TXID_M')) => { const r = h1(); const id = headerId(r); return mkViewArr(mkAnchor(3000, id), 3000, [r, h2(hRepeat(51), root)]) },
  d: (root = P('TXID_D')) => { const h = h1d(root); return mkViewArr(mkAnchor(3000, headerId(h)), 3000, [h]) },
  empty: () => mkViewArr({ $: 'NoAnchor' }, 0, []),
  brc62: () => mkViewArr(mkAnchor(814435, P('2b674c97fd92bf8882211c38feb005c210cc58c0f79bf4030000000000000000')), 814435, [
    headerRecord({
      version: 594247680,
      prev_block: P('08c8c675e8be23d7ca0f6fc78f34a0b68b6a71dba7dc84060000000000000000'),
      merkle_root: P('006ecac0ee105d73f32bb202d2d3a2ca160cac69195aeb38bf56eec40c646fbb'),
      timestamp: 1697654692,
      bits: 0x180c28d1,
      nonce: 1783718184,
    }),
  ]),
}
const KNOWN = {
  none: () => ({ $: 'Nil' }),
  matching: () => cons([U32List(P('TXID_A'))]),
  wrong: () => cons([U32List(P('FORGED_LEAF'))]),
}

const atomicLib = (await import(pathToFileURL(resolve(atomicArtifact)))).default
const opsLib = (await import(pathToFileURL(resolve(opsArtifact)))).default
const verifyAtomic = atomicLib['verify_atomic']
const verifyAtomicLinkageFixture = atomicLib['verify_atomic_linkage_fixture']
const mergeComponents = opsLib['merge_components']
const extractRoots = opsLib['extract_roots']
const extractRootsLinkageFixture = opsLib['extract_roots_linkage_fixture']
const serializeV2 = opsLib['serialize_v2'] || opsLib['beef_wire:serialize_v2']
// serialize_v2 is the checked serializer: it returns a Bend Result.
// Unwrap Done; a Fail here is a hard driver error (surfaced as threw:).
const serializeV2Checked = (proof) => {
  const r = serializeV2(proof)
  if (r && r.$ === 'Done') return r.value
  throw new Error('serialize_v2 rejected: ' + JSON.stringify(r && r.error))
}
const recordTxid = opsLib['record_txid']
const parseV2 = opsLib['deserialize_v2_checked'] || atomicLib['beef_wire:deserialize_v2_checked'] || opsLib['beef_wire:deserialize_v2_checked']

const classifyError = (e) => {
  if (!e) return 'unknown'
  const parts = []
  let cur = e
  while (cur && cur.$) {
    parts.push(cur.$)
    cur = cur.error
  }
  // strip the innermost marker if it is a pure wrapper like Graph/Spv/Bump/AtomicError
  const keep = parts.filter((p) => !['AtomicError', 'Graph', 'Spv', 'Bump'].includes(p))
  const head = parts[parts.length - 1]
  if (keep.length) return keep.join(':')
  return parts.join(':')
}
const classify = (res) => {
  if (!res || typeof res !== 'object') return { ok: false, tag: 'Threw', detail: String(res) }
  if (res.$ === 'Done') {
    const v = res.value
    if (v && v.$ === 'AtomicOk') {
      return { ok: true, tag: 'AtomicOk', status: (v.status && v.status.$) || 'unknown',
               n_records: Number(v.n_records), n_anchored: Number(v.n_anchored), n_agreement: Number(v.n_agreement) }
    }
    return { ok: true, tag: (v && v.$) || 'unknown', value: v }
  }
  if (res.$ === 'Fail') return { ok: false, tag: 'Fail', value: classifyError(res.error) }
  return { ok: false, tag: 'Unexpected', detail: JSON.stringify(res).slice(0, 200) }
}
const txidSet = (beef) => {
  const out = []
  let cur = beef.txs
  while (cur && cur.$ === 'Con') {
    const rec = cur.head
    out.push(bytesToHex(listToBytes(recordTxid(rec))))
    cur = cur.tail
  }
  return out
}

const buildDiamond = ([l, r]) => {
  const aParsed = parseV2(U32List(P(l)))
  const bParsed = parseV2(U32List(P(r)))
  const a = aParsed.$ === 'Done' ? aParsed.value : aParsed
  const b = bParsed.$ === 'Done' ? bParsed.value : bParsed
  return mergeComponents(a, b)
}
const atomicWrap = (subjectHex, innerHex) => U32List(Array.from(Buffer.concat([
  Buffer.from([1, 1, 1, 1]),
  Buffer.from(P(subjectHex)),
  Buffer.from(hexToBytes(innerHex)),
])))

const lanes = readFileSync(atomicPath, 'utf8').split('\n').filter((l) => l.trim().length > 0).map((l) => JSON.parse(l))
let failures = 0
for (const fx of lanes) {
  const id = fx.id
  let res = null
  let threw = null
  try {
    const view = VIEWS[fx.context.view](fx.context.root && P(fx.context.root))
    const known = Array.isArray(fx.context.known)
      ? cons(fx.context.known.map((txid) => U32List(P(txid))))
      : KNOWN[fx.context.known]()
    const verify = fx.context.linkage ? verifyAtomicLinkageFixture : verifyAtomic
    const extract = fx.context.linkage ? extractRootsLinkageFixture : extractRoots
    if (fx.input.atomic) {
      res = verify(U32List(P(fx.input.atomic)), view, known)
    } else if (fx.input.merge_from) {
      const mergedRaw = buildDiamond(fx.input.merge_from)
      const mergedV2 = mergedRaw.$ === 'Done' ? mergedRaw.value : null
      if (mergedRaw.$ !== 'Done') {
        threw = `merge_components failed: ${classifyError(mergedRaw.error)}`
      } else if (fx.expected.kind === 'outcome') {
        let proof = mergedV2
        if (fx.input.extract_first) {
          const extracted = extract(mergedV2, cons([U32List(P(fx.input.subject))]), known, view)
          if (extracted.$ !== 'Done') {
            throw new Error('extract_roots failed: ' + classifyError(extracted.error))
          }
          proof = extracted.value
        }
        const innerHex = bytesToHex(listToBytes(serializeV2Checked(proof)))
        res = verify(atomicWrap(fx.input.subject, innerHex), view, known)
      } else if (fx.expected.kind === 'txids') {
        res = extract(mergedV2, cons([U32List(P(fx.input.subject))]), known, view)
      } else if (fx.expected.kind === 'error') {
        const innerHex = bytesToHex(listToBytes(serializeV2Checked(mergedV2)))
        res = verify(atomicWrap(fx.input.subject, innerHex), view, known)
      } else {
        threw = 'unsupported merge lane expectation'
      }
    } else {
      threw = 'unsupported lane shape'
    }
  } catch (e) {
    threw = String((e && e.stack) || (e && e.message) || e).slice(0, 400)
  }
  const c = classify(res)
  const exp = fx.expected
  let ok = false
  let detail = ''
  if (exp.kind === 'outcome') {
    if (c.ok && c.tag === 'AtomicOk' && c.status === exp.status && c.n_records === exp.n_records && c.n_anchored === exp.n_anchored && c.n_agreement === exp.n_agreement) ok = true
    else detail = `want AtomicOk(n=${exp.n_records},anchored=${exp.n_anchored},agreement=${exp.n_agreement},${exp.status}) got ${JSON.stringify(c)}`
  } else if (exp.kind === 'error') {
    if (!c.ok && c.tag === 'Fail' && c.value === exp.value) ok = true
    else detail = `want Fail(${exp.value}) got ${JSON.stringify(c)}`
  } else if (exp.kind === 'txids') {
    if (c.ok && c.tag === 'BeefV2' && c.value) {
      const got = txidSet(c.value).sort()
      const want = exp.value.map((k) => bytesToHex(P(k.length === 64 ? k : 'TXID_' + k.toUpperCase()))).sort()
      ok = JSON.stringify(got) === JSON.stringify(want)
      if (!ok) detail = `want txids ${JSON.stringify(want)} got ${JSON.stringify(got)}`
    } else {
      detail = `want BeefV2 got ${JSON.stringify(c).slice(0, 200)}`
    }
  } else if (threw) {
    detail = `threw: ${threw}`
  }
  if (ok) console.log(`PASS ${id}`)
  else { console.log(`FAIL ${id} ${detail}`); failures += 1 }
}
console.log(failures === 0 ? 'RESULT ok' : 'RESULT fail')
process.exit(failures === 0 ? 0 : 1)
