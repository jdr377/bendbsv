#!/usr/bin/env node
/*
 * Bend-to-SDK interoperability driver for bsv-plan-messages-real (Batch V).
 *
 * Usage: node conformance/messages_sdk_driver.mjs <artifact.mjs>
 *   artifact.mjs: ESM artifact of pkgs/protocols/messages_real.bend
 *   (see `python3 scripts/conformance.py --prepare-artifact pkgs/protocols/messages_real.bend`)
 *
 * Checks that the Bend implementation interoperates with the pinned SDK
 * (@bsv/sdk@4.0.1): a Bend-produced signed message verifies with the SDK's
 * verifier, and a Bend-produced encrypted message decrypts with the SDK's
 * decryptor. Also checks the negative lanes: mutated payload, invalid tag,
 * wrong recipient. Key material is the fixed test vector material from
 * conformance/fixtures/batch-v-worker/messages-interop (not secrets).
 *
 * Exit code: 0 iff every check passes, 1 otherwise, 2 on harness failure.
 */
import { pathToFileURL, fileURLToPath } from 'node:url'
import { resolve, dirname } from 'node:path'

const [,, artifactArg] = process.argv
if (!artifactArg) {
  console.error('usage: node messages_sdk_driver.mjs <artifact.mjs>')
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

// The retained driver uses the npm artifact of the pinned SDK (@bsv/sdk@4.0.1).
// Install it with:
//   cd .scratch/sdk-interop && npm init -y && npm install @bsv/sdk@4.0.1
// The reference corpus (ReferenceRepos/ts-stack) is NOT executed; see
// conformance/fixtures/batch-v-worker/messages-interop/README.md for provenance.
const sdkPath = pathToFileURL(resolve(repoRoot, '.scratch/sdk-interop/node_modules/@bsv/sdk/dist/esm/mod.js')).href
const { PrivateKey, SignedMessage, EncryptedMessage } = await import(sdkPath).catch((e) => {
  console.error(`error: cannot load the pinned SDK at ${sdkPath}`)
  console.error('install it with: (cd .scratch/sdk-interop && npm install @bsv/sdk@4.0.1)')
  console.error(e.message)
  process.exit(2)
})

const S_HEX = '1000000000000000000000000000000000000000000000000000000000000001'
const R_HEX = '2000000000000000000000000000000000000000000000000000000000000002'
const R_PUB = '035e7c830fcdd0ca30dc875beae26e8c805ba633ae3451ec335550696fff072153'
const MESSAGE_HEX = '42656e642d425356204261746368205620776f726b65723a204252432d37372f37382053444b20696e7465726f7020766563746f72'
const PLAINTEXT_HEX = MESSAGE_HEX
const KEYID = '0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20'
const IV = 'a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf'

const hexToBytes = (h) => { const o = []; for (let i = 0; i < h.length; i += 2) o.push(parseInt(h.slice(i, i + 2), 16)); return o }
const U32List = (bytes) => {
  let l = { $: 'Nil' }
  for (let i = bytes.length - 1; i >= 0; i--) l = { $: 'Con', head: bytes[i], tail: l }
  return l
}
const listToBytes = (l) => { const o = []; let cur = l; while (cur && cur.$ === 'Con') { o.push(cur.head); cur = cur.tail } return o }
const bytesToHex = (bytes) => bytes.map((b) => b.toString(16).padStart(2, '0')).join('')

const signer = PrivateKey.fromHex(S_HEX)
const recipient = PrivateKey.fromHex(R_HEX)
const recipientPub = recipient.toPublicKey()
const messageBytes = hexToBytes(MESSAGE_HEX)
const keyIdBytes = U32List(hexToBytes(KEYID))
const ivBytes = U32List(hexToBytes(IV))

const lib = (await import(pathToFileURL(artifactPath))).default
const results = []
const check = (id, ok, detail) => {
  results.push({ id, ok, detail })
  console.log(`${ok ? 'PASS' : 'FAIL'} ${id}${detail ? ` (${detail})` : ''}`)
}

// ---- Bend signs (designated) -> SDK verifies
const designated = lib['sign_message_designated'](U32List(messageBytes), U32List(hexToBytes(S_HEX)), U32List(hexToBytes(R_PUB)), keyIdBytes)
if (designated.$ !== 'Done') {
  check('bend-sign-designated', false, `artifact returned ${designated.$}`)
} else {
  const env = designated.value
  const envelope = [
    ...hexToBytes('42423301'),
    ...listToBytes(env.signer),
    ...listToBytes(env.verifier),
    ...listToBytes(env.key_id),
    ...listToBytes(env.signature),
  ]
  try {
    const ok = SignedMessage.verify(messageBytes, envelope, recipient)
    check('bend-sign-designated-sdk-verify', ok === true, `sdk verify=${ok}`)
  } catch (e) {
    check('bend-sign-designated-sdk-verify', false, `threw: ${e.message}`)
  }
  // mutated message must not verify
  const mutated = [...messageBytes]
  mutated[0] ^= 0x01
  let mutatedOk = null
  try { mutatedOk = SignedMessage.verify(mutated, envelope, recipient) } catch { mutatedOk = false }
  check('bend-sign-designated-sdk-rejects-mutated', mutatedOk === false, `sdk verify=${mutatedOk}`)
}

// ---- Bend signs (anyone) -> SDK verifies (anyone)
const anyone = lib['sign_message_anyone'](U32List(messageBytes), U32List(hexToBytes(S_HEX)), keyIdBytes)
if (anyone.$ !== 'Done') {
  check('bend-sign-anyone', false, `artifact returned ${anyone.$}`)
} else {
  const env = anyone.value
  const envelope = [
    ...hexToBytes('42423301'),
    ...listToBytes(env.signer),
    ...listToBytes(env.verifier),
    ...listToBytes(env.key_id),
    ...listToBytes(env.signature),
  ]
  try {
    const ok = SignedMessage.verify(messageBytes, envelope)
    check('bend-sign-anyone-sdk-verify', ok === true, `sdk verify=${ok}`)
  } catch (e) {
    check('bend-sign-anyone-sdk-verify', false, `threw: ${e.message}`)
  }
}

// ---- Bend encrypts -> SDK decrypts
const encrypted = lib['encrypt_encrypted'](U32List(messageBytes), U32List(hexToBytes(S_HEX)), U32List(hexToBytes(R_PUB)), keyIdBytes, ivBytes)
if (encrypted.$ !== 'Done') {
  check('bend-encrypt', false, `artifact returned ${encrypted.$}`)
} else {
  const env = encrypted.value
  const envelope = [
    ...hexToBytes('42421033'),
    ...listToBytes(env.sender),
    ...listToBytes(env.recipient),
    ...listToBytes(env.key_id),
    ...listToBytes(env.ciphertext),
  ]
  try {
    const decrypted = EncryptedMessage.decrypt(envelope, recipient)
    check('bend-encrypt-sdk-decrypt', bytesToHex(decrypted) === PLAINTEXT_HEX)
  } catch (e) {
    check('bend-encrypt-sdk-decrypt', false, `threw: ${e.message}`)
  }
  // wrong recipient must throw
  let wrongThrew = false
  try { EncryptedMessage.decrypt(envelope, signer) } catch { wrongThrew = true }
  check('bend-encrypt-sdk-rejects-wrong-recipient', wrongThrew === true)
  // tampered tag must throw
  const tampered = [...envelope]
  tampered[tampered.length - 1] ^= 0x01
  let tagThrew = false
  try { EncryptedMessage.decrypt(tampered, recipient) } catch { tagThrew = true }
  check('bend-encrypt-sdk-rejects-tampered-tag', tagThrew === true)
}

const failed = results.filter((r) => !r.ok)
console.log(failed.length === 0 ? `SDK-INTEROP PASS ${results.length}/${results.length}` : `SDK-INTEROP FAIL ${failed.length}/${results.length}`)
process.exit(failed.length === 0 ? 0 : 1)
