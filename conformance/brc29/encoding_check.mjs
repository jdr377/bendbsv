import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { isDeepStrictEqual } from 'node:util'

const [artifactPath, vectorsPath] = process.argv.slice(2)
if (!artifactPath || !vectorsPath) {
  console.error('usage: node conformance/brc29/encoding_check.mjs <esm-artifact> <vectors.json>')
  process.exit(2)
}

const bend = (await import(pathToFileURL(artifactPath).href)).default
const vectors = JSON.parse(readFileSync(vectorsPath, 'utf8'))

function toList(arr) {
  let out = { $: 'Nil' }
  for (let i = arr.length - 1; i >= 0; --i) out = { $: 'Con', head: arr[i], tail: out }
  return out
}

function fromList(xs) {
  const out = []
  while (xs.$ === 'Con') {
    out.push(xs.head)
    xs = xs.tail
  }
  if (xs.$ !== 'Nil') throw new Error('malformed Bend List')
  return out
}

function toBendStr(s) {
  return String(s)
}

function fromBendStr(s) {
  if (typeof s !== 'string') throw new Error('malformed Bend String')
  return s
}

function asciiBytes(s) {
  return Array.from(Buffer.from(s, 'utf8'))
}

function req(cond, msg) {
  if (!cond) {
    console.error('FAIL', msg)
    process.exit(1)
  }
}

let passed = 0
function check(id, cond) {
  req(cond, id)
  console.log('PASS', id)
  passed++
}

// 1. Exact BRC-29 synthetic conformance vector: 00 01 7f 80 ff (0029.md:187-194)
const syn = [0, 1, 127, 128, 255]
const encSyn = bend.encode_peerpay_tx_bytes(toList(syn))
check('enc-synthetic-peerpay-encode', encSyn.$ === 'Done' && fromBendStr(encSyn.value) === '[0,1,127,128,255]')

const decSyn = bend.decode_peerpay_tx_bytes(toList(asciiBytes('[0,1,127,128,255]')))
check('enc-synthetic-peerpay-decode', decSyn.$ === 'Done' && isDeepStrictEqual(fromList(decSyn.value), syn))

const decWs = bend.decode_peerpay_tx_bytes(toList(asciiBytes(' \t\n[ 0 , 1 , 127 , 128 , 255 ]\r\n ')))
check('enc-synthetic-peerpay-whitespace', decWs.$ === 'Done' && isDeepStrictEqual(fromList(decWs.value), syn))

const encB64 = bend.encode_explicit_base64_tx_bytes(toList(syn))
check('enc-synthetic-base64-encode', encB64.$ === 'Done' && fromBendStr(encB64.value) === 'AAF/gP8=')

const decB64 = bend.decode_explicit_base64_tx_bytes(toBendStr('AAF/gP8='))
check('enc-synthetic-base64-decode', decB64.$ === 'Done' && isDeepStrictEqual(fromList(decB64.value), syn))

// 2. Real Atomic BEEF round-trip through PeerPay numeric array AND explicit base64 (exact bytes preserved!)
const realAtomic = Array.from(Buffer.from(vectors.payment_atomic_hex, 'hex'))
const encRealPp = bend.encode_peerpay_tx_bytes(toList(realAtomic))
req(encRealPp.$ === 'Done', 'enc-real-atomic-peerpay-encode')
const decRealPp = bend.decode_peerpay_tx_bytes(toList(asciiBytes(fromBendStr(encRealPp.value))))
check('enc-real-atomic-peerpay-roundtrip', decRealPp.$ === 'Done' && isDeepStrictEqual(fromList(decRealPp.value), realAtomic))

const encRealB64 = bend.encode_explicit_base64_tx_bytes(toList(realAtomic))
req(encRealB64.$ === 'Done', 'enc-real-atomic-b64-encode')
const b64Str = fromBendStr(encRealB64.value)
req(b64Str === Buffer.from(realAtomic).toString('base64'), 'enc-real-atomic-b64-oracle-match')
const decRealB64 = bend.decode_explicit_base64_tx_bytes(toBendStr(b64Str))
check('enc-real-atomic-b64-roundtrip', decRealB64.$ === 'Done' && isDeepStrictEqual(fromList(decRealB64.value), realAtomic))

// 3. All malformed PeerPay representations MUST reject (0029.md:92-94, 181, 187-194)
const badPeerPay = [
  ['enc-reject-empty-array', '[]'],
  ['enc-reject-base64-string', '"AAF/gP8="'],
  ['enc-reject-numeric-key-object', '{"0":0,"1":1,"2":127,"3":128,"4":255}'],
  ['enc-reject-gt-255', '[0,1,127,128,256]'],
  ['enc-reject-four-digit', '[1000]'],
  ['enc-reject-negative', '[-1]'],
  ['enc-reject-float', '[0.5]'],
  ['enc-reject-exponent', '[1e2]'],
  ['enc-reject-string-element', '["0"]'],
  ['enc-reject-leading-zero', '[01]'],
  ['enc-reject-trailing-comma', '[0,]'],
  ['enc-reject-leading-comma', '[,0]'],
  ['enc-reject-trailing-garbage', '[0,1]x'],
  ['enc-reject-unterminated', '[0,1'],
  ['enc-reject-empty-input', '   '],
]
for (const [id, text] of badPeerPay) {
  const res = bend.decode_peerpay_tx_bytes(toList(asciiBytes(text)))
  check(id, res.$ === 'Fail')
}
check('enc-reject-encode-empty', bend.encode_peerpay_tx_bytes(toList([])).$ === 'Fail')
check('enc-reject-encode-256', bend.encode_peerpay_tx_bytes(toList([0, 256])).$ === 'Fail')
check('enc-reject-base64-empty', bend.decode_explicit_base64_tx_bytes(toBendStr('')).$ === 'Fail')
check('enc-reject-base64-malformed', bend.decode_explicit_base64_tx_bytes(toBendStr('not!base64!')).$ === 'Fail')

// 4. BRC-197 fixed-child predicate + 3 distinguishing near-misses (0029.md:32, 56-58)
const anyoneBytes = fromList(bend.anyone_pub_sec())
const expectedAnyone = Array.from(Buffer.from('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'hex'))
check('brc197-anyone-pubkey-exact', isDeepStrictEqual(anyoneBytes, expectedAnyone))
function isTrue(b) { return b === true || b?.$ === 'True' }
function isFalse(b) { return b === false || b?.$ === 'False' }
check('brc197-exact-triple-flagged', isTrue(bend.is_brc197_fixed_child(toBendStr('brc197'), toBendStr('authority'), toList(expectedAnyone))))
check('brc197-nearmiss-prefix-only-allowed', isFalse(bend.is_brc197_fixed_child(toBendStr('brc197'), toBendStr('out1'), toList(expectedAnyone))))
check('brc197-nearmiss-anyone-only-allowed', isFalse(bend.is_brc197_fixed_child(toBendStr('pay-any'), toBendStr('1'), toList(expectedAnyone))))
const alicePub = Array.from(Buffer.from(vectors.sender_pub_hex, 'hex'))
check('brc197-nearmiss-non-anyone-allowed', isFalse(bend.is_brc197_fixed_child(toBendStr('brc197'), toBendStr('authority'), toList(alicePub))))

// 5. Invoice exact-text preservation (Unicode & base64-looking text, 0029.md:34-45, 119-121)
const invB64 = bend.brc29_invoice_string(toBendStr('AAF/gP8='), toBendStr('café-支払'))
check('invoice-preserves-exact-text', invB64.$ === 'Done' && fromBendStr(invB64.value) === '2-3241645161d8-AAF/gP8= café-支払')
check('invoice-rejects-empty-prefix', bend.brc29_invoice_string(toBendStr(''), toBendStr('1')).$ === 'Fail')
check('invoice-rejects-empty-suffix', bend.brc29_invoice_string(toBendStr('p1'), toBendStr('')).$ === 'Fail')

console.log(`BRC29_ENCODING_OK count=${passed}`)
