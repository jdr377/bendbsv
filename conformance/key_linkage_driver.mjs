import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const [artifact, fixtures] = process.argv.slice(2)
if (!artifact || !fixtures) {
  throw new Error('usage: key_linkage_driver.mjs <artifact.mjs> <fixtures.jsonl>')
}
const { default: bend } = await import(pathToFileURL(resolve(artifact)).href)

function list(bytes) {
  let tail = { $: 'Nil' }
  for (let i = bytes.length - 1; i >= 0; i--) {
    tail = { $: 'Con', head: bytes[i], tail }
  }
  return tail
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

function outcome(capability, args) {
  if (capability === 'brc2_decrypt') {
    const [priv, pub, inv, ct] = args
    return fromBendStr(bend.fixture_brc2_decrypt(list(priv), list(pub), list(inv), list(ct)))
  }
  if (capability === 'schnorr_prove') {
    const [priv, cp, nonce] = args
    return fromBendStr(bend.fixture_schnorr_prove(list(priv), list(cp), list(nonce)))
  }
  if (capability === 'verify_bytes') {
    const [a, b, s, proof] = args
    return fromBendStr(bend.fixture_verify_bytes(list(a), list(b), list(s), list(proof)))
  }
  if (capability === 'cp_revelation') {
    const [vPriv, prover, verifier, cp, revTime, encLink, encProof] = args
    return fromBendStr(bend.fixture_cp_revelation(
      list(vPriv), list(prover), list(verifier), list(cp),
      revTime.toString('utf8'), list(encLink), list(encProof)
    ))
  }
  if (capability === 'spec_revelation') {
    const [vPriv, prover, verifier, cp, level, proto, keyId, encLink, encProof] = args
    return fromBendStr(bend.fixture_spec_revelation(
      list(vPriv), list(prover), list(verifier), list(cp),
      level[0], proto.toString('utf8'), keyId.toString('utf8'),
      list(encLink), list(encProof)
    ))
  }
  throw new Error(`unknown key-linkage fixture capability ${capability}`)
}

const seen = new Set()
const lines = readFileSync(fixtures, 'utf8').trimEnd().split('\n')
for (const line of lines) {
  const fixture = JSON.parse(line)
  const { id, capability, args, expected } = fixture
  if (typeof id !== 'string' || seen.has(id) || expected?.kind !== 'value' ||
      !Array.isArray(args) || args.some(a => typeof a !== 'string' || !/^(?:[0-9a-f]{2})*$/.test(a))) {
    throw new Error(`invalid or duplicate key-linkage fixture ${id}`)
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
