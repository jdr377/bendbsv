import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const [artifact, fixtures] = process.argv.slice(2)
if (!artifact || !fixtures) {
  throw new Error('usage: batch_verify_driver.mjs <artifact.mjs> <fixtures.jsonl>')
}
const { default: bend } = await import(pathToFileURL(resolve(artifact)).href)

function list(items) {
  let tail = { $: 'Nil' }
  for (let i = items.length - 1; i >= 0; i--) {
    tail = { $: 'Con', head: items[i], tail }
  }
  return tail
}

function byteList(buf) {
  return list(Array.from(buf))
}

function fromBendStr(s) {
  if (typeof s === 'string') return s
  const out = []
  let cur = s
  while (cur && cur.$ === 'SCon') {
    const ch = cur.head
    out.push(String.fromCodePoint(typeof ch === 'number' ? ch : ch.code))
    cur = cur.tail
  }
  return out.join('')
}

function u32le(buf) {
  if (buf.length !== 4) throw new Error(`expected 4-byte u32, got ${buf.length}`)
  return buf.readUInt32LE(0)
}

function outcome(capability, args) {
  if (capability === 'bumps_batch') {
    const [mode, minChunk, strictTag, hasAnchor, baseLo, anchorId, nHdrsBuf, ...rest] = args
    const nHdrs = u32le(nHdrsBuf)
    const hdrs = rest.slice(0, nHdrs)
    const bumps = rest.slice(nHdrs)
    return fromBendStr(bend.fixture_bumps_batch(
      u32le(mode), u32le(minChunk), u32le(strictTag), u32le(hasAnchor), u32le(baseLo),
      byteList(anchorId), list(hdrs.map(byteList)), list(bumps.map(byteList))
    ))
  }
  if (capability === 'beefs_batch') {
    const [mode, minChunk, strictTag, hasAnchor, baseLo, anchorId, nHdrsBuf, ...rest1] = args
    const nHdrs = u32le(nHdrsBuf)
    const hdrs = rest1.slice(0, nHdrs)
    const [nKnownBuf, ...rest2] = rest1.slice(nHdrs)
    const nKnown = u32le(nKnownBuf)
    const known = rest2.slice(0, nKnown)
    const beefs = rest2.slice(nKnown)
    return fromBendStr(bend.fixture_beefs_batch(
      u32le(mode), u32le(minChunk), u32le(strictTag), u32le(hasAnchor), u32le(baseLo),
      byteList(anchorId), list(hdrs.map(byteList)), list(known.map(byteList)), list(beefs.map(byteList))
    ))
  }
  if (capability === 'shared_batch') {
    const [mode, minChunk, strictTag, hasAnchor, baseLo, anchorId, nHdrsBuf, ...rest1] = args
    const nHdrs = u32le(nHdrsBuf)
    const hdrs = rest1.slice(0, nHdrs)
    const [nKnownBuf, ...rest2] = rest1.slice(nHdrs)
    const nKnown = u32le(nKnownBuf)
    const known = rest2.slice(0, nKnown)
    const [sharedBeef, ...children] = rest2.slice(nKnown)
    return fromBendStr(bend.fixture_shared_batch(
      u32le(mode), u32le(minChunk), u32le(strictTag), u32le(hasAnchor), u32le(baseLo),
      byteList(anchorId), list(hdrs.map(byteList)), list(known.map(byteList)),
      byteList(sharedBeef), list(children.map(byteList))
    ))
  }
  throw new Error(`unknown batch-verify fixture capability ${capability}`)
}

const seen = new Set()
const lines = readFileSync(fixtures, 'utf8').trimEnd().split('\n')
for (const line of lines) {
  const fixture = JSON.parse(line)
  const { id, capability, args, expected } = fixture
  if (typeof id !== 'string' || seen.has(id) || expected?.kind !== 'value' ||
      !Array.isArray(args) || args.some(a => typeof a !== 'string' || !/^(?:[0-9a-f]{2})*$/.test(a))) {
    throw new Error(`invalid or duplicate batch-verify fixture ${id}`)
  }
  seen.add(id)
  try {
    const got = outcome(capability, args.map(arg => Buffer.from(arg, 'hex')))
    if (got === expected.value) {
      console.log(`PASS ${id}`)
    } else {
      console.log(`FAIL ${id} expected ${expected.value}, got ${got}`)
      process.exitCode = 1
    }
  } catch (error) {
    console.log(`FAIL ${id} ${error.message}`)
    process.exitCode = 1
  }
}
