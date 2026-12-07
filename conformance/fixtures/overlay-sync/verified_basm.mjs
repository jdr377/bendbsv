import { createHash } from 'node:crypto'
import { chainView } from '../graph-sync/mined_output.mjs'
import { mineHeader } from '../overlay-sessions/release_evidence.mjs'

const sha = bytes => createHash('sha256').update(bytes).digest()
const hash256 = bytes => sha(sha(bytes))

function merkleRoot(hashes) {
  if (hashes.length === 0) return Buffer.alloc(32)
  let level = hashes
  while (level.length > 1) {
    const parents = []
    for (let i = 0; i < level.length; i += 2) {
      parents.push(hash256(Buffer.concat([level[i], level[i + 1] ?? level[i]])))
    }
    level = parents
  }
  return level[0]
}

export function basmCases(bend, api) {
  const { list, items, u64 } = api
  const hex = bytes => Buffer.from(items(bytes)).toString('hex')
  const hashes = Array.from({ length: 5 }, (_, i) => sha(Buffer.of(12, i)))
  const offsets = [0, 3, 7, 8, 11]
  const topic = Buffer.from('tm_basm_fixture')
  const all = hashes.map((hash, i) => [offsets[i], hash])
  const entry = ([offset, hash]) => ({ $: 'AdmittedTx', offset: u64(offset), txid: list(hash) })
  const sum = leaves => bend.basm_summary(list(leaves.map(entry)))
  const status = result => result.$ === 'Done' ? result.value.$ : result.error.$
  const summary = result => result.$ === 'Done' ? [hex(result.value.root), result.value.count.lo] : result.error.$
  const expected = leaves => [merkleRoot(leaves.map(([, hash]) => hash)).toString('hex'), leaves.length]
  const base = 27
  const blockLeaves = hashes.slice(0, 2)
  const firstRoot = merkleRoot(blockLeaves)
  const first = mineHeader(Buffer.alloc(32), firstRoot, 1800000001)
  const firstHash = hash256(first)
  const second = mineHeader(firstHash, Buffer.alloc(32, 26), 1800000002)
  const secondHash = hash256(second)
  const fork = mineHeader(Buffer.alloc(32), firstRoot, 1800000003)
  const forkHash = hash256(fork)
  const headerArg = bytes => items(chainView(bytes, null, base, api).headers)[0]
  const buildView = (headers, anchor) => ({
    ...chainView(headers[0], anchor, base, api), headers: list(headers.map(headerArg)),
  })
  const view = buildView([first, second], firstHash)
  const forkView = buildView([fork], forkHash)
  const admitted = [[0, blockLeaves[0]], [1, blockLeaves[1]]]
  const leaf = (offset, hash, flags = 2) => Buffer.concat([Buffer.of(offset, flags), hash])
  const proof = (left = 2, right = 2, height = base) => Buffer.concat([
    Buffer.of(height, 1, 2), leaf(0, blockLeaves[0], left), leaf(1, blockLeaves[1], right),
  ])
  const makeAnchor = (entries, { height = base, blockId = firstHash, count = entries.length,
    root = merkleRoot(entries.map(([, h]) => Buffer.from(h))), name = topic } = {}) => ({
    $: 'Tba', topic: list(name), block_height: height, block_hash: list(blockId),
    basm_root: list(root), admitted_count: u64(count),
  })
  function verify(entries = admitted, { anchor = makeAnchor(entries), witness = proof(), selected = view, block = first } = {}) {
    return bend.verify_tba(anchor, list(entries.map(entry)), witness === null ? { $: 'None' } : { $: 'Some', value: list(witness) },
      headerArg(block), selected)
  }
  const verified = verify()
  const secondVerified = verify([], { anchor: makeAnchor([], { height: base + 1, blockId: secondHash }), witness: null, block: second })
  const verifiedLeft = verify(admitted.slice(0, 1), { witness: proof(2, 0) })
  const verifiedRight = verify(admitted.slice(1), { witness: proof(0, 2) })
  const forkVerified = verify(admitted, { anchor: makeAnchor(admitted, { blockId: forkHash }), selected: forkView, block: fork })
  const initial = bend.begin_tac(list(topic), base)
  const checked = result => {
    if (result.$ !== 'Done') throw Error('fixture could not prepare BRC-136 evidence: ' + result.error.$)
    return result.value
  }
  const tac1 = bend.advance_tac(initial, checked(verified))
  const tac2 = bend.advance_tac(checked(tac1), checked(secondVerified))
  const wantTac1 = hash256(Buffer.concat([Buffer.alloc(32), firstHash, firstRoot]))
  const wantTac2 = hash256(Buffer.concat([wantTac1, secondHash, Buffer.alloc(32)]))
  const diff = checked(bend.reconcile_tba(checked(verifiedLeft), checked(verifiedRight)))
  const offsetsOf = rows => items(rows).map(row => row.offset.lo)
  const display = hash => Buffer.from(hash).reverse().toString('hex')
  const tbaJson = { topic: topic.toString(), blockHeight: base, blockHash: display(firstHash),
    basmRoot: display(firstRoot), admittedCount: 2 }
  const jsonWire = JSON.stringify(tbaJson)
  const decodeJson = wire => bend.decode_tba_json(list(Buffer.from(wire)))
  const decoded = decodeJson(jsonWire)
  const verifyJson = result => result.$ === 'Done' ? status(verify(admitted, { anchor: result.value })) : result.error.$

  return [
    ['basm-json-anchor-verified', verifyJson(decoded), 'VerifiedTba'],
    ['basm-json-projection', decoded.$ === 'Done' && [hex(decoded.value.topic), decoded.value.block_height,
      hex(decoded.value.block_hash), hex(decoded.value.basm_root), decoded.value.admitted_count.lo],
    [topic.toString('hex'), base, firstHash.toString('hex'), firstRoot.toString('hex'), 2]],
    ['basm-json-utf8-topic', hex(checked(decodeJson(JSON.stringify({ ...tbaJson, topic: 'tm_é' }))).topic),
      Buffer.from('tm_é').toString('hex')],
    ['basm-json-display-reversed', verifyJson(decodeJson(JSON.stringify({ ...tbaJson, blockHash: firstHash.toString('hex') }))),
      'BasmBadBlock'],
    ['basm-json-duplicate-field', status(decodeJson(jsonWire.replace('"topic":', '"blockHeight":1,"topic":'))), 'TbaJsonMalformed'],
    ['basm-json-unknown-field', status(decodeJson(JSON.stringify({ ...tbaJson, commitment: 1 }))), 'TbaJsonMalformed'],
    ['basm-json-uppercase-hash', status(decodeJson(JSON.stringify({ ...tbaJson, basmRoot: tbaJson.basmRoot.toUpperCase() }))),
      'TbaJsonMalformed'],
    ['basm-json-short-hash', status(decodeJson(JSON.stringify({ ...tbaJson, basmRoot: 'ab' }))), 'TbaJsonShape'],
    ['basm-json-oversized-height', status(decodeJson(JSON.stringify({ ...tbaJson, blockHeight: 4294967296 }))), 'TbaJsonMalformed'],
    ['basm-json-unsafe-count', status(decodeJson(JSON.stringify({ ...tbaJson, admittedCount: 2 ** 53 }))), 'TbaJsonMalformed'],
    ['basm-json-negative-count', status(decodeJson(JSON.stringify({ ...tbaJson, admittedCount: -1 }))), 'TbaJsonMalformed'],
    ['basm-json-wire-bound', status(decodeJson(Buffer.alloc(8193, 32))), 'TbaJsonLimit'],
    ['basm-empty', summary(sum([])), expected([])],
    ['basm-singleton', summary(sum(all.slice(0, 1))), expected(all.slice(0, 1))],
    ['basm-three-original-order', summary(sum(all.slice(0, 3))), expected(all.slice(0, 3))],
    ['basm-five-odd-duplication', summary(sum(all)), expected(all)],
    ['basm-repeated-txid-preserved', summary(sum([[0, hashes[0]], [1, hashes[0]]])), expected([[0, hashes[0]], [1, hashes[0]]])],
    ['basm-offsets-not-sorted', status(sum([all[1], all[0]])), 'BasmInvalidOrder'],
    ['basm-offsets-duplicate', status(sum([all[0], all[0]])), 'BasmInvalidOrder'],
    ['basm-txid-domain', status(sum([[1, [256, ...hashes[0].subarray(1)]]])), 'BasmMalformedTxid'],
    ['basm-verify-two-leaves', hex(checked(verified).anchor.basm_root), firstRoot.toString('hex')],
    ['basm-verify-empty-anchor', status(secondVerified), 'VerifiedTba'],
    ['basm-verify-wrong-count', status(verify(admitted, { anchor: makeAnchor(admitted, { count: 3 }) })), 'BasmAnchorMismatch'],
    ['basm-verify-wrong-root', status(verify(admitted, { anchor: makeAnchor(admitted, { root: Buffer.alloc(32) }) })), 'BasmAnchorMismatch'],
    ['basm-verify-wrong-offset', status(verify([[0, hashes[0]], [2, hashes[1]]])), 'BasmMissingMember'],
    ['basm-verify-unmarked-claimed-leaf', status(verify(admitted, { witness: proof(2, 0) })), 'BasmMissingMember'],
    ['basm-verify-other-height-proof', status(verify(admitted, { witness: proof(2, 2, base + 1) })), 'BasmMissingMember'],
    ['basm-verify-unanchored', status(verify(admitted, { selected: buildView([first, second], null) })), 'BasmUntrustedAnchor'],
    ['basm-verify-reorg-same-merkle-root', status(verify(admitted, { selected: forkView })), 'BasmBadBlock'],
    ['basm-verify-missing-proof', status(verify(admitted, { witness: null })), 'BasmMissingProof'],
    ['basm-tac-two-heights', hex(checked(tac2).digest), wantTac2.toString('hex')],
    ['basm-tac-reject-skipped-height', status(bend.advance_tac(initial, checked(secondVerified))), 'BasmTacWrongPosition'],
    ['basm-reconcile-missing-both-sides', [offsetsOf(diff.missing_locally), offsetsOf(diff.missing_remotely)], [[1], [0]]],
    ['basm-reconcile-refuse-fork', status(bend.reconcile_tba(checked(verified), checked(forkVerified))), 'BasmAnchorMismatch'],
  ]
}
