#!/usr/bin/env node
/*
 * BRC-43-derive fixture driver for the validated BRC-43 request boundary
 * wired to the real BRC-42 derivation (bsv-plan-brc43-derive).
 *
 * Usage: node conformance/brc43_derive_driver.mjs <artifact.mjs> <fixtures.jsonl>
 *
 * Host adapter only: JSON -> Bend constructor conversion and result
 * comparison. No cryptography is reimplemented here: the ECDH/HMAC/scalar
 * arithmetic runs inside the freshly compiled artifact
 * (--prepare-artifact from pkgs/crypto/brc43_contract.bend).
 *
 * Expected "value" classes in fixtures.jsonl:
 *   ok           (+ optional sec / priv byte-exact match)
 *   unsupported  (NotPermitted: BRC-29 payment namespace, private op)
 *   fail:Invalid (malformed request)
 *   agree        (private/public agreement holds)
 *   differs      (mutated invoice derives a different child)
 *   <number>     (availability_tag / specific probes)
 * Exit code: 0 iff every fixture id is reported exactly once as PASS,
 *            1 on any mismatch, 2 on harness failure.
 */
import { readFileSync } from 'node:fs'
import { pathToFileURL, fileURLToPath } from 'node:url'
import { dirname, resolve } from 'node:path'

const [,, artifact, fixturesPath] = process.argv
if (!artifact || !fixturesPath) {
  console.error('usage: node brc43_derive_driver.mjs <artifact.mjs> <fixtures.jsonl>')
  process.exit(2)
}
const here = dirname(fileURLToPath(import.meta.url))

const hexToBytes = (h) => Array.from({ length: h.length / 2 }, (_, i) => parseInt(h.substr(i * 2, 2), 16))
const cons = (xs) => { let l = { $: 'Nil' }; for (let i = xs.length - 1; i >= 0; i--) l = { $: 'Con', head: xs[i], tail: l }; return l }
const listToArray = (l) => { const out = []; let cur = l; while (cur && cur.$ === 'Con') { out.push(cur.head); cur = cur.tail } return out }
const bytesToHex = (l) => listToArray(l).map((x) => Number(x).toString(16).padStart(2, '0')).join('')
const bytes = (xs) => cons(xs)

const lib = (await import(pathToFileURL(resolve(artifact)))).default

const mkCp = (c) => {
  if (c.$ === 'Self') return { $: 'Self' }
  if (c.$ === 'Anyone') return { $: 'Anyone' }
  if (c.$ === 'Explicit') return { $: 'Explicit', sec: bytes(c.sec) }
  throw new Error('unknown counterparty constructor ' + c.$)
}
const levelCtor = (n) => ({ $: n === 0 ? 'Level0' : n === 1 ? 'Level1' : 'Level2' })
const mkInv43 = (level, name, keyId) => ({
  $: 'Invoice43',
  level: levelCtor(level),
  name: { $: 'ProtocolName', normalized: name, bytes: bytes(Array.from(Buffer.from(name, 'utf8'))) },
  key: { $: 'KeyId', bytes: bytes(Array.from(Buffer.from(keyId, 'utf8'))) },
})
const opOf = (o) => ({ $: o === 'Private' ? 'Private' : 'Public' })
const secHexOf = (res) =>
  res.$ === 'Done' && res.value && res.value.$ === 'ChildPublic' ? bytesToHex(res.value.sec) : null
const isNotPermitted = (res) => res.$ === 'Done' && res.value && res.value.$ === 'NotPermitted'

const secretFromBytes = lib['secret_from_bytes'] || lib['scalar256:secret_from_bytes']
const pubOfPrivBytes = (privBytes) => {
  const r = lib['pub_from_scalars'](secretFromBytes(bytes(privBytes)))
  return r.$ === 'Done' ? r.value : null
}

const handleLane = (fx) => {
  const fxIn = fx.input || {}
  if (fx.capability === 'agree') {
    const senderPriv = hexToBytes(fxIn.senderPriv)
    const recipientPriv = hexToBytes(fxIn.recipientPriv)
    const senderPub = pubOfPrivBytes(senderPriv)
    const recipientPub = pubOfPrivBytes(recipientPriv)
    const inv = mkInv43(fxIn.level, fxIn.protocolName, fxIn.keyId)
    const childPub = lib['derive_child'](bytes(senderPriv), inv, { $: 'Explicit', sec: recipientPub }, { $: 'Public' })
    const childPriv = lib['derive_child'](bytes(recipientPriv), inv, { $: 'Explicit', sec: senderPub }, { $: 'Private' })
    if (childPub.$ !== 'Done' || childPriv.$ !== 'Done') return 'fail'
    const pubOfPriv = pubOfPrivBytes(listToArray(childPriv.value.scalar_bytes))
    return bytesToHex(pubOfPriv) === bytesToHex(childPub.value.sec) ? 'agree' : 'disagree'
  }
  if (fx.capability === 'agree_self') {
    const priv = hexToBytes(fxIn.priv)
    const inv = mkInv43(fxIn.level, fxIn.protocolName, fxIn.keyId)
    const counterparty = { $: 'Self' }
    const childPub = lib['derive_public_key_with_target'](bytes(priv), inv, counterparty, { $: 'True' })
    const otherPub = lib['derive_public_key_with_target'](bytes(priv), inv, counterparty, { $: 'False' })
    const childPriv = lib['derive_child'](bytes(priv), inv, counterparty, { $: 'Private' })
    if (childPub.$ !== 'Done' || otherPub.$ !== 'Done' || childPriv.$ !== 'Done') return 'fail'
    const pubOfPriv = pubOfPrivBytes(listToArray(childPriv.value.scalar_bytes))
    const localSec = bytesToHex(childPub.value)
    return bytesToHex(pubOfPriv) === localSec && bytesToHex(otherPub.value) === localSec ? 'agree' : 'disagree'
  }
  if (fx.capability === 'derivation_availability') {
    return String(Number(lib['availability_tag'](lib['derivation_availability']())))
  }
  if (fx.capability === 'protocol_name') {
    const r = lib['make_protocol_name'](fxIn.raw)
    return r.$ === 'Done' ? 'ok' : 'fail:Invalid'
  }

  const op = opOf(fxIn.operation && fxIn.operation.$ === 'Private' ? 'Private' : 'Public')
  if (fx.capability === 'mutates') {
    const res = lib['derive_child_bytes'](bytes(fxIn.priv), bytes(fxIn.rawInvoice), mkCp(fxIn.counterparty), op)
    const sec = secHexOf(res)
    return sec !== null && sec !== fxIn.baselineSec ? 'differs' : 'same_or_fail'
  }
  const cp = mkCp(fxIn.counterparty)
  let res
  if (fxIn.rawInvoice) {
    res = lib['derive_child_bytes'](bytes(fxIn.priv), bytes(fxIn.rawInvoice), cp, op)
  } else {
    const inv = mkInv43(fxIn.level, fxIn.protocolName, fxIn.keyId)
    res = lib['derive_child'](bytes(fxIn.priv), inv, cp, op)
  }
  if (isNotPermitted(res)) return 'unsupported'
  if (res.$ === 'Fail') return 'fail:Invalid'
  if (res.$ !== 'Done') return 'unexpected'
  if (res.value.$ === 'ChildPublic') {
    const sec = bytesToHex(res.value.sec)
    if (fx.expected.sec && fx.expected.sec !== sec) return 'sec-mismatch'
    return 'ok'
  }
  if (res.value.$ === 'ChildPrivate') {
    const scalar = res.value.scalar_bytes
    if (fx.expected.priv) {
      return bytesToHex(scalar) === fx.expected.priv ? 'ok' : 'priv-mismatch'
    }
    return 'ok'
  }
  return 'unexpected'
}

const lanes = readFileSync(fixturesPath, 'utf8').split('\n').filter((l) => l.trim().length > 0).map((l) => JSON.parse(l))
let failures = 0
const seen = new Set()
for (const fx of lanes) {
  const id = fx.id
  let got = 'Threw'
  try {
    got = handleLane(fx)
  } catch (e) {
    got = `threw:${String((e && e.message) || e).slice(0, 200)}`
  }
  const want = fx.expected.value
  if (seen.has(id)) { console.log(`FAIL ${id} duplicate-fixture-id`); failures += 1; continue }
  seen.add(id)
  const ok = want === 'ok' && got === 'ok'
    || want === 'unsupported' && got === 'unsupported'
    || want === 'fail:Invalid' && got === 'fail:Invalid'
    || want === 'agree' && got === 'agree'
    || want === 'differs' && got === 'differs'
    || want === got
  if (ok) console.log(`PASS ${id}`)
  else { console.log(`FAIL ${id} want=${want} got=${got}`); failures += 1 }
}
for (const fx of lanes) {
  if (!seen.has(fx.id)) { console.log(`FAIL ${fx.id} no-verdict-reported`); failures += 1 }
}
console.log(failures === 0 ? 'RESULT ok' : 'RESULT fail')
process.exit(failures === 0 ? 0 : 1)
