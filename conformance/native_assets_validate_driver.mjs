import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const [artifact, fixtures] = process.argv.slice(2)
if (!artifact || !fixtures) {
  throw new Error('usage: native_assets_validate_driver.mjs <artifact.mjs> <fixtures.jsonl>')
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

function listOfByteLists(hexArr) {
  return list(hexArr.map(h => byteList(Buffer.from(h, 'hex'))))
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
  if (capability === 'capabilities') {
    return fromBendStr(bend.fixture_capabilities())
  }
  if (capability === 'bnt_walk') {
    const [deployEf, deployVout, ver, clsTag, issId, isItem, hasAuth, hasMax, maxLo, maxHi, maxHops, ...pkgTxs] = args
    return fromBendStr(bend.fixture_bnt_walk(
      byteList(deployEf), u32le(deployVout), u32le(ver), u32le(clsTag), byteList(issId),
      u32le(isItem), u32le(hasAuth), u32le(hasMax), u32le(maxLo), u32le(maxHi),
      u32le(maxHops), list(pkgTxs.map(b => byteList(b)))
    ))
  }
  if (capability === 'ipt_transfer') {
    const [deployEf, deployVout, ver, clsTag, issId, isItem, hasAuth, hasMax, maxLo, maxHi, transferEf] = args
    return fromBendStr(bend.fixture_ipt_transfer(
      byteList(deployEf), u32le(deployVout), u32le(ver), u32le(clsTag), byteList(issId),
      u32le(isItem), u32le(hasAuth), u32le(hasMax), u32le(maxLo), u32le(maxHi),
      byteList(transferEf)
    ))
  }
  if (capability === 'ipt_decision') {
    const [trustedCountBuf, ...rest] = args
    const nTrusted = u32le(trustedCountBuf)
    const trusted = rest.slice(0, nTrusted)
    const [issId, kind, assetHex, reqHex, reason, sigDer] = rest.slice(nTrusted)
    return fromBendStr(bend.fixture_ipt_decision(
      list(trusted.map(b => byteList(b))), byteList(issId), kind.toString('utf8'),
      assetHex.toString('utf8'), reqHex.toString('utf8'), reason.toString('utf8'), byteList(sigDer)
    ))
  }
  if (capability === 'ipt_terms') {
    const [trustedCountBuf, ...rest] = args
    const nTrusted = u32le(trustedCountBuf)
    const trusted = rest.slice(0, nTrusted)
    const [issId, assetHex, feeStr, feeScript, validUntilStr, sigDer] = rest.slice(nTrusted)
    return fromBendStr(bend.fixture_ipt_terms(
      list(trusted.map(b => byteList(b))), byteList(issId),
      assetHex.toString('utf8'), feeStr.toString('utf8'), byteList(feeScript),
      validUntilStr.toString('utf8'), byteList(sigDer)
    ))
  }
  if (capability === 'ipt_linkage') {
    const [identitySec, offset32, holderSec] = args
    return fromBendStr(bend.fixture_ipt_linkage(byteList(identitySec), byteList(offset32), byteList(holderSec)))
  }
  if (capability === 'step_commitment') {
    const [proofType, envBytes, vkDigest, expectedTxid, expectedAid] = args
    return fromBendStr(bend.fixture_step_commitment(
      proofType.toString('utf8'), byteList(envBytes), byteList(vkDigest),
      byteList(expectedTxid), byteList(expectedAid)
    ))
  }
  if (capability === 'step_walk_skip') {
    const [proofType, envBytes, vkDigest, expectedTxid, expectedAid] = args
    return fromBendStr(bend.fixture_step_walk_skip(
      proofType.toString('utf8'), byteList(envBytes), byteList(vkDigest),
      byteList(expectedTxid), byteList(expectedAid)
    ))
  }
  throw new Error(`unknown native-assets fixture capability ${capability}`)
}

const seen = new Set()
const lines = readFileSync(fixtures, 'utf8').trimEnd().split('\n')
for (const line of lines) {
  const fixture = JSON.parse(line)
  const { id, capability, args, expected } = fixture
  if (typeof id !== 'string' || seen.has(id) || expected?.kind !== 'value' ||
      !Array.isArray(args) || args.some(a => typeof a !== 'string' || !/^(?:[0-9a-f]{2})*$/.test(a))) {
    throw new Error(`invalid or duplicate native-assets fixture ${id}`)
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
