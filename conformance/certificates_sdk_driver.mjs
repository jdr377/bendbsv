#!/usr/bin/env node
/*
 * Bend-to-SDK interoperability driver for bsv-plan-certificates-real (Batch V).
 *
 * Usage: node conformance/certificates_sdk_driver.mjs <artifact.mjs>
 *   artifact.mjs: ESM artifact of pkgs/protocols/certificates_real.bend
 *   (see `python3 scripts/conformance.py --prepare-artifact pkgs/protocols/certificates_real.bend`)
 *
 * Checks that the Bend implementation interoperates with the pinned SDK
 * (@bsv/sdk@4.0.1): a Bend-produced certificate signature (DER, RFC 6979,
 * low-S) is byte-identical to the SDK's and verifies with the SDK's own
 * certificate verifier; and a tampered signature fails.
 * Key material is the fixed test vector material from
 * conformance/fixtures/batch-v-worker/certificates-interop (not secrets).
 *
 * Exit code: 0 iff every check passes, 1 otherwise, 2 on harness failure.
 */
import assert from 'node:assert/strict'
import { createCipheriv, createHash } from 'node:crypto'
import { pathToFileURL, fileURLToPath } from 'node:url'
import { resolve, dirname } from 'node:path'

const [,, artifactArg, issuerSdk] = process.argv
if (!artifactArg) {
  console.error('usage: node certificates_sdk_driver.mjs <artifact.mjs>')
  console.error('       node certificates_sdk_driver.mjs --generate-mixed-prefix [sdk-bundle.mjs]')
  process.exit(2)
}
const here = fileURLToPath(import.meta.url)
const hereWin = process.platform === 'win32'
  ? here.replace(/^\/([a-zA-Z])\//, (_, d) => `${d.toUpperCase()}:\\`).replace(/\//g, '\\')
  : here
const repoRoot = resolve(dirname(hereWin), '..')
const artifactPath = hereWin.startsWith('/mnt/')
  ? artifactArg.replace(/^\/mnt\/([a-z])\//, (_, d) => `${d.toUpperCase()}:/`).replace(/\//g, '\\')
  : resolve(artifactArg)

const pinnedSdk = '.scratch/sdk-interop/node_modules/@bsv/sdk/dist/esm/mod.js'
const sdkPath = pathToFileURL(issuerSdk ? resolve(issuerSdk) : resolve(repoRoot, pinnedSdk)).href
const sdk = await import(sdkPath).catch((e) => {
  console.error(`error: cannot load the pinned SDK at ${sdkPath}`)
  console.error('The mixed transcript accepts a bundle built from the pinned SDK source.')
  console.error(e.message)
  process.exit(2)
})
const { Certificate } = sdk

const TYPE_BYTES = Array.from({ length: 32 }, (_, i) => i + 1)
const SERIAL_BYTES = Array.from({ length: 32 }, (_, i) => 0x65 + i)
const TYPE_B64 = 'AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA='
const SERIAL_B64 = 'ZWZnaGlqa2xtbm9wcXJzdHV2d3h5ent8fX5/gIGCg4Q='
const SUBJECT_PRIV = '4d'.repeat(32)
const CERTIFIER_PRIV = '2b'.repeat(32)
const SUBJECT_PUB = [3, 113, 16, 47, 200, 107, 92, 87, 108, 114, 244, 17, 224, 131, 204, 3, 235, 131, 209, 181, 80, 101, 64, 107, 162, 164, 131, 32, 141, 187, 80, 116, 171]
const CERTIFIER_PUB = [2, 187, 88, 181, 254, 202, 80, 92, 116, 237, 192, 0, 216, 40, 47, 197, 86, 229, 26, 16, 36, 252, 142, 125, 126, 86, 198, 248, 135, 197, 200, 213, 242]
const SUBJECT_HEX = SUBJECT_PUB.map((b) => b.toString(16).padStart(2, '0')).join('')
const CERTIFIER_HEX = CERTIFIER_PUB.map((b) => b.toString(16).padStart(2, '0')).join('')
const TXID = [...Array(31).fill(0), 1]
const TXID_HEX = TXID.map((b) => b.toString(16).padStart(2, '0')).join('')
const VOUT = 7
const ALPHA_FIELD = 'ooBlpt+No+I4zO2+VWAKFt82i07SPPRmpTRF2uXLCukyHMmL6Jrfmcq9g8cAzkZ4c8ZRhICDSK3GtJDJZ7M1ZFHpGYvq1r1t9YeUOrCazAxucRvjkLLs'
const BETA_FIELD = 'ye27fDrR2f0O7KZNUDWpqjLQl14knckd+A/IyZ/6ySKf9zxr0cl51aOWkw3K3Yx3mShTOrG7kEGV/gmFew=='
const ALPHA_NAME = Array.from(new TextEncoder().encode('alpha'))
const BETA_NAME = Array.from(new TextEncoder().encode('beta'))
const ALPHA_VALUE = Array.from(new TextEncoder().encode(ALPHA_FIELD))
const BETA_VALUE = Array.from(new TextEncoder().encode(BETA_FIELD))

// Recovery of the signed prefix starts with an SDK-authenticated transcript.
// The independent Node encoder and AES-GCM inputs make the oracle reproducible.
async function generateMixedPrefix() {
  const { KeyDeriver, MasterCertificate, PrivateKey, ProtoWallet } = sdk
  const subjectKey = PrivateKey.fromHex(SUBJECT_PRIV)
  const certifierKey = PrivateKey.fromHex(CERTIFIER_PRIV)
  const subjectWallet = new ProtoWallet(subjectKey)
  const certifierWallet = new ProtoWallet(certifierKey)
  const subject = subjectKey.toPublicKey().toString()
  const certifier = certifierKey.toPublicKey().toString()
  const outpoint = `${TXID_HEX}.253`
  const enumeration = ['B', 'a-b', 'a_b', 'A', '\u00e9', 'e\u0301']
  const ordered = [...enumeration].sort((a, b) => a.localeCompare(b))
  const revealName = '\u00e9'

  function fixtureBytes(label, name) {
    return createHash('sha256').update(`bendbsv conformance/${label}/${name}`).digest()
  }

  function encrypt(key, iv, bytes) {
    const cipher = createCipheriv('aes-256-gcm', key, iv)
    return Buffer.concat([iv, cipher.update(bytes), cipher.final(), cipher.getAuthTag()]).toString('base64')
  }

  const plaintext = name => Buffer.from(`Signed certificate field ${name}`)
  const fields = Object.fromEntries(enumeration.map(name => [
    name,
    encrypt(fixtureBytes('key', name), fixtureBytes('field iv', name), plaintext(name))
  ]))
  const fieldKey = fixtureBytes('key', revealName)
  const masterKey = new KeyDeriver(certifierKey).deriveSymmetricKey([2, 'certificate field encryption'], revealName, subject)
  const keyring = {
    [revealName]: encrypt(Buffer.from(masterKey.toArray('be', 32)), fixtureBytes('master iv', revealName), fieldKey)
  }
  const cert = new Certificate(TYPE_B64, SERIAL_B64, subject, certifier, outpoint, fields)
  await cert.sign(certifierWallet)
  assert.equal(await cert.verify(), true)
  const revealed = await MasterCertificate.decryptField(subjectWallet, keyring, revealName, fields[revealName], certifier)
  assert.equal(revealed.decryptedFieldValue, plaintext(revealName).toString())

  function frame(name) {
    const fieldName = Buffer.from(name)
    const fieldValue = Buffer.from(fields[name])
    assert.ok(fieldName.length < 253 && fieldValue.length < 253)
    return Buffer.concat([Buffer.from([fieldName.length]), fieldName, Buffer.from([fieldValue.length]), fieldValue])
  }

  const unsignedHeader = Buffer.concat([
    Buffer.from(TYPE_B64, 'base64'), Buffer.from(SERIAL_B64, 'base64'), Buffer.from(subject, 'hex'),
    Buffer.from(certifier, 'hex'), Buffer.from(TXID_HEX, 'hex'),
    Buffer.from([253, 253, 0, enumeration.length])
  ])
  const layout = names => Buffer.concat([unsignedHeader, ...names.map(frame)])
  const prefix = Buffer.from(cert.toBinary(false))
  const core = Buffer.from(cert.toBinary(true))
  assert.deepEqual(prefix, layout(ordered))
  assert.deepEqual(core, Buffer.concat([prefix, Buffer.from(cert.signature, 'hex')]))

  const swapped = [...ordered]
  const first = swapped.indexOf('\u00e9')
  const second = swapped.indexOf('e\u0301')
  ;[swapped[first], swapped[second]] = [swapped[second], swapped[first]]
  const reordered = new Certificate(TYPE_B64, SERIAL_B64, subject, certifier, outpoint,
    Object.fromEntries(swapped.map(name => [name, fields[name]])), cert.signature)
  assert.equal(await reordered.verify(), false)

  const malformed = Buffer.from(prefix)
  const damagedOffset = unsignedHeader.length + ordered.slice(0, first).reduce((n, name) => n + frame(name).length, 0)
  malformed[damagedOffset + 1] = 255

  return {
    node: process.version,
    icu: process.versions.icu,
    locale: Intl.Collator().resolvedOptions().locale,
    enumeration,
    ordered,
    prefix: prefix.toString('hex'),
    signature: cert.signature,
    core: core.toString('hex'),
    reordered: layout(swapped).toString('hex') + cert.signature,
    malformed: malformed.toString('hex') + cert.signature,
    reveal: {
      name: Buffer.from(revealName).toString('hex'),
      subjectPrivate: SUBJECT_PRIV,
      certifier,
      wrapped: Buffer.from(keyring[revealName]).toString('hex'),
      plaintext: plaintext(revealName).toString('hex')
    }
  }
}

if (artifactArg === '--generate-mixed-prefix') {
  console.log(JSON.stringify(await generateMixedPrefix(), null, 2))
  process.exit(0)
}

const results = []
const check = (id, ok, detail) => {
  results.push({ id, ok })
  console.log(`${ok ? 'PASS' : 'FAIL'} ${id}${detail ? ` (${detail})` : ''}`)
}

const U32List = (arr) => arr.reduceRight((acc, b) => ({ $: 'Con', head: b, tail: acc }), { $: 'Nil' })

const mkField = (nameBytes, valueBytes) => ({ $: 'CertField', name: U32List(nameBytes), encrypted_value: U32List(valueBytes) })

const lib = (await import(pathToFileURL(artifactPath))).default

// Anyone-counterparty certificate signature, Bend -> DER hex.
const fieldsList = U32List([mkField(ALPHA_NAME, ALPHA_VALUE), mkField(BETA_NAME, BETA_VALUE)])
const bendSign = lib['sign_certificate'](U32List(TYPE_BYTES), U32List(SERIAL_BYTES), U32List(SUBJECT_PUB), U32List(CERTIFIER_PUB), U32List(TXID), VOUT, fieldsList, U32List(Array.from(CERTIFIER_PRIV.match(/../g)).map((h) => parseInt(h, 16))))

if (bendSign.$ !== 'Done') {
  check('bend-sign', false, `artifact returned ${bendSign.$}`)
} else {
  const derBytes = []
  let cur = bendSign.value
  while (cur && cur.$ === 'Con') { derBytes.push(cur.head); cur = cur.tail }
  const bendDerHex = derBytes.map((b) => b.toString(16).padStart(2, '0')).join('')
  const SDK_PINNED = '3045022100ae24efa2d99ca747c3f445ca761675be980da3799dd979ab845a2e3162c6bc8f02204bf93543511f9667850f645dfcb297bf8a144176f702961df2e3cd121209e9be'
  check('bend-sign-byte-identical', bendDerHex === SDK_PINNED, `bend der=${bendDerHex}`)

  const cert = new Certificate(TYPE_B64, SERIAL_B64, SUBJECT_HEX, CERTIFIER_HEX, `${TXID_HEX}.${VOUT}`, { alpha: ALPHA_FIELD, beta: BETA_FIELD }, bendDerHex)
  let ok = false
  try { ok = await cert.verify() } catch (e) { ok = false }
  check('bend-sign-sdk-verifies', ok === true, `sdk verify()=${ok}`)

  // Tampered signature must not verify.
  const tampered = bendDerHex.slice(0, 30) + (bendDerHex.slice(30, 32) === 'ff' ? 'fe' : 'ff') + bendDerHex.slice(32)
  const certBad = new Certificate(TYPE_B64, SERIAL_B64, SUBJECT_HEX, CERTIFIER_HEX, `${TXID_HEX}.${VOUT}`, { alpha: ALPHA_FIELD, beta: BETA_FIELD }, tampered)
  let badOk = null
  try { badOk = await certBad.verify() } catch { badOk = false }
  check('bend-sign-sdk-rejects-tampered', badOk === false, `sdk verify()=${badOk}`)
}

const failed = results.filter((r) => !r.ok)
if (failed.length > 0) {
  console.log(`SDK-INTEROP FAILED ${failed.length}/${results.length}`)
  process.exit(1)
}
console.log(`SDK-INTEROP PASS ${results.length}/${results.length}`)
process.exit(0)
