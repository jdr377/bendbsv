import { createCipheriv, createDecipheriv, createHash, createHmac } from 'node:crypto'
import { writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

// Independent secp256k1 + BRC-2 + BRC-69 + BRC-72 + BRC-94 + BRC-97 oracle
// Cross-checked against published BRC-72 examples (ReferenceRepos/BRCs/key-derivation/0072.md)
// and ReferenceRepos/ts-stack/packages/sdk/src/primitives/{Schnorr.ts,__tests/Schnorr.test.ts}.

const P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn
const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n
const GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n
const GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n
const G = { x: GX, y: GY }

function mod(a, m = P) {
  const r = a % m
  return r >= 0n ? r : r + m
}

function modPow(base, exp, m = P) {
  let result = 1n
  let b = mod(base, m)
  let e = exp
  while (e > 0n) {
    if (e & 1n) result = mod(result * b, m)
    b = mod(b * b, m)
    e >>= 1n
  }
  return result
}

function modInv(a, m = P) {
  return modPow(a, m - 2n, m)
}

function ptAdd(A, B) {
  if (!A) return B
  if (!B) return A
  if (A.x === B.x) {
    if (mod(A.y + B.y) === 0n) return null
    const lam = mod(3n * A.x * A.x * modInv(2n * A.y))
    const x = mod(lam * lam - 2n * A.x)
    const y = mod(lam * (A.x - x) - A.y)
    return { x, y }
  }
  const lam = mod((B.y - A.y) * modInv(B.x - A.x))
  const x = mod(lam * lam - A.x - B.x)
  const y = mod(lam * (A.x - x) - A.y)
  return { x, y }
}

function ptMul(k, pt = G) {
  let acc = null
  let cur = pt
  let s = mod(k, N)
  while (s > 0n) {
    if (s & 1n) acc = ptAdd(acc, cur)
    cur = ptAdd(cur, cur)
    s >>= 1n
  }
  return acc
}

function toBe32(v) {
  return Buffer.from(v.toString(16).padStart(64, '0'), 'hex')
}

function fromBe(buf) {
  return BigInt('0x' + Buffer.from(buf).toString('hex'))
}

function encodeCompressed(pt) {
  const prefix = (pt.y & 1n) === 0n ? 0x02 : 0x03
  return Buffer.concat([Buffer.from([prefix]), toBe32(pt.x)])
}

function decodeCompressed(buf) {
  const b = Buffer.from(buf)
  if (b.length !== 33 || (b[0] !== 0x02 && b[0] !== 0x03)) {
    throw new Error('bad compressed pubkey')
  }
  const x = fromBe(b.subarray(1))
  const rhs = mod(x * x * x + 7n)
  let y = modPow(rhs, (P + 1n) / 4n)
  if (mod(y * y) !== rhs) throw new Error('off curve')
  if (((y & 1n) === 1n) !== (b[0] === 0x03)) y = P - y
  return { x, y }
}

function sha256(buf) {
  return createHash('sha256').update(buf).digest()
}

function hmacSha256(key, msg) {
  return createHmac('sha256', key).update(msg).digest()
}

function brc42Tweak(privScalar, pubPt, invoiceUtf8) {
  const shared = encodeCompressed(ptMul(privScalar, pubPt))
  return mod(fromBe(hmacSha256(shared, Buffer.from(invoiceUtf8, 'utf8'))), N)
}

function brc2SymKey(myPriv, theirPubPt, invoiceUtf8) {
  const tweak = brc42Tweak(myPriv, theirPubPt, invoiceUtf8)
  const childPriv = mod(myPriv + tweak, N)
  const childPub = ptAdd(theirPubPt, ptMul(tweak, G))
  const ecdh = ptMul(childPriv, childPub)
  return toBe32(ecdh.x)
}

function brc2Encrypt(myPriv, theirPubPt, invoiceUtf8, iv32, plaintext) {
  const key = brc2SymKey(myPriv, theirPubPt, invoiceUtf8)
  const cipher = createCipheriv('aes-256-gcm', key, iv32)
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()])
  const tag = cipher.getAuthTag()
  return Buffer.concat([iv32, ct, tag])
}

function brc2Decrypt(myPriv, theirPubPt, invoiceUtf8, payload) {
  const key = brc2SymKey(myPriv, theirPubPt, invoiceUtf8)
  const iv = payload.subarray(0, 32)
  const ct = payload.subarray(32, payload.length - 16)
  const tag = payload.subarray(payload.length - 16)
  const decipher = createDecipheriv('aes-256-gcm', key, iv)
  decipher.setAuthTag(tag)
  return Buffer.concat([decipher.update(ct), decipher.final()])
}

function schnorrChallenge(A, B, S, SPrime, R) {
  const msg = Buffer.concat([
    encodeCompressed(A),
    encodeCompressed(B),
    encodeCompressed(S),
    encodeCompressed(SPrime),
    encodeCompressed(R)
  ])
  return mod(fromBe(sha256(msg)), N)
}

function schnorrProve(a, B, r) {
  const A = ptMul(a, G)
  const S = ptMul(a, B)
  const R = ptMul(r, G)
  const SPrime = ptMul(r, B)
  const e = schnorrChallenge(A, B, S, SPrime, R)
  const z = mod(r + e * a, N)
  return { A, S, R, SPrime, e, z }
}

// --- 1. Cross-check published BRC-2 official test vector (ReferenceRepos/BRCs/wallet/0002.md lines 114-139) ---
const brc2Priv = fromBe(Buffer.from('6a2991c9de20e38b31d7ea147bf55f5039e4bbc073160f5e0d541d1f17e321b8', 'hex'))
const brc2Pub = encodeCompressed(ptMul(brc2Priv, G))
if (brc2Pub.toString('hex') !== '025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097') {
  throw new Error('BRC-2 official pubkey mismatch')
}
const brc2Counterparty = Buffer.from('0294c479f762f6baa97fbcd4393564c1d7bd8336ebd15928135bbcf575cd1a71a1', 'hex')
const brc2Cipher = Buffer.from([
  252, 203, 216, 184, 29, 161, 223, 212, 16, 193, 94, 99, 31, 140, 99, 43,
  61, 236, 184, 67, 54, 105, 199, 47, 11, 19, 184, 127, 2, 165, 125, 9,
  188, 195, 196, 39, 120, 130, 213, 95, 186, 89, 64, 28, 1, 80, 20, 213,
  159, 133, 98, 253, 128, 105, 113, 247, 197, 152, 236, 64, 166, 207, 113, 134,
  65, 38, 58, 24, 127, 145, 140, 206, 47, 70, 146, 84, 186, 72, 95, 35,
  154, 112, 178, 55, 72, 124
])
const brc2Invoice = '2-brc2 test-42'
const brc2Plain = brc2Decrypt(brc2Priv, decodeCompressed(brc2Counterparty), brc2Invoice, brc2Cipher)
if (brc2Plain.toString('utf8') !== 'BRC-2 Encryption Compliance Validated!') {
  throw new Error(`BRC-2 official vector mismatch: ${brc2Plain.toString('utf8')}`)
}
console.log('Published BRC-2 official vector cross-checked OK!')

// --- 2. Fixed keys from Schnorr.test.ts + deterministic nonces ---
const aFixed = 0x0000123456789abcdef123456789abcdef123456789abcdef123456789abcdefn
const bFixed = 0x0000abcdef123456789abcdef123456789abcdef123456789abcdef123456789n
const vFixed = 0x000000000000000000000000000000000000000000000000000000000000002an
const rFixed = 0x7777777777777777777777777777777777777777777777777777777777777777n

const A = ptMul(aFixed, G)
const B = ptMul(bFixed, G)
const V = ptMul(vFixed, G)
const p = schnorrProve(aFixed, B, rFixed)
const proofBin = Buffer.concat([encodeCompressed(p.R), encodeCompressed(p.SPrime), toBe32(p.z)])

// Find a deterministic nonce rSmall where z has leading 0x00 byte (so 31-byte minimal z works!)
let rSmall = 1n
let RCur = G
let SPCur = B
let pSmall = null
while (true) {
  const eCand = schnorrChallenge(A, B, p.S, SPCur, RCur)
  const zCand = mod(rSmall + eCand * aFixed, N)
  const zb = toBe32(zCand)
  if (zb[0] === 0) {
    pSmall = { A, S: p.S, R: RCur, SPrime: SPCur, e: eCand, z: zCand, zMin: zb.subarray(1) }
    break
  }
  rSmall += 1n
  RCur = ptAdd(RCur, G)
  SPCur = ptAdd(SPCur, B)
}
const proofBinMinZ = Buffer.concat([encodeCompressed(pSmall.R), encodeCompressed(pSmall.SPrime), pSmall.zMin])

// Crafted Equation-1-holds, Equation-2-fails proof:
// Prover knows a (so sets z = r + e*a mod n where e uses WRONG shared secret S_bad = S + G).
// Then z*G == R + e*A (Equation 1 PASSES!), but z*B == r*B + e*(a*B) != S' + e*(S + G) (Equation 2 FAILS!).
const SBad = ptAdd(p.S, G)
const eEq2Fail = schnorrChallenge(A, B, SBad, p.SPrime, p.R)
const zEq2Fail = mod(rFixed + eEq2Fail * aFixed, N)
const proofBinEq2Fail = Buffer.concat([encodeCompressed(p.R), encodeCompressed(p.SPrime), toBe32(zEq2Fail)])

// Tampered proofs
const proofTamperedR = Buffer.concat([encodeCompressed(ptAdd(p.R, G)), encodeCompressed(p.SPrime), toBe32(p.z)])
const proofTamperedSPrime = Buffer.concat([encodeCompressed(p.R), encodeCompressed(ptAdd(p.SPrime, G)), toBe32(p.z)])
const proofTamperedZ = Buffer.concat([encodeCompressed(p.R), encodeCompressed(p.SPrime), toBe32(mod(p.z + 1n, N))])

// Invalid points & scalars
// x = 5 is off-curve on secp256k1 (5^3 + 7 = 132 is not a quadratic residue mod p)
const offCurveX5 = Buffer.concat([Buffer.from([0x02]), toBe32(5n)])
const infinityPub = Buffer.from([0x00])
const hybridPub = Buffer.concat([Buffer.from([0x06]), toBe32(A.x), toBe32(A.y)])
const uncompressedR = Buffer.concat([Buffer.from([0x04]), toBe32(p.R.x), toBe32(p.R.y)])
const proofBadRPrefix = Buffer.concat([Buffer.from([0x04]), toBe32(p.R.x), encodeCompressed(p.SPrime), toBe32(p.z)])
const proofOffCurveSPrime = Buffer.concat([encodeCompressed(p.R), offCurveX5, toBe32(p.z)])
const proofZeroZ = Buffer.concat([encodeCompressed(p.R), encodeCompressed(p.SPrime), toBe32(0n)])
const proofNModZ = Buffer.concat([encodeCompressed(p.R), encodeCompressed(p.SPrime), toBe32(N)])
const proofShort66 = Buffer.concat([encodeCompressed(p.R), encodeCompressed(p.SPrime)])
const proofLong99 = Buffer.concat([encodeCompressed(p.R), encodeCompressed(p.SPrime), Buffer.alloc(33, 1)])

// End-to-end BRC-72 encrypted revelations (prover = aFixed, counterparty = B, verifier = V)
const revTime = '2026-12-02T05:00:00.000Z'
const cpInvStr = `2-counterparty linkage revelation-${revTime}`
const iv1 = Buffer.from('0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20', 'hex')
const iv2 = Buffer.from('2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40', 'hex')
const encLinkageCp = brc2Encrypt(aFixed, V, cpInvStr, iv1, encodeCompressed(p.S))
const encProofCp = brc2Encrypt(aFixed, V, cpInvStr, iv2, proofBin)
const encProofCpTampered = Buffer.from(encProofCp)
encProofCpTampered[encProofCpTampered.length - 1] ^= 0x01

// Expected child public key derived from verified Method-1 shared secret for [2, "social"] / "4"
const socialOffset = hmacSha256(encodeCompressed(p.S), Buffer.from('2-social-4', 'utf8'))
const expectedChildPub = encodeCompressed(ptAdd(A, ptMul(mod(fromBe(socialOffset), N), G)))

// End-to-end BRC-72 + BRC-97 specific revelations
const specOuterInv = '2-specific linkage revelation 2 social-4'
const encSpecOffset = brc2Encrypt(aFixed, V, specOuterInv, iv1, socialOffset)
const encSpecProofZeroOk = brc2Encrypt(aFixed, V, specOuterInv, iv2, Buffer.from([0x00]))
const encSpecProofZeroNonEmpty = brc2Encrypt(aFixed, V, specOuterInv, iv2, Buffer.from([0x00, 0x01]))
const encSpecProofType1 = brc2Encrypt(aFixed, V, specOuterInv, iv2, Buffer.from([0x01, 0xaa, 0xbb]))
const encSpecProofType255 = brc2Encrypt(aFixed, V, specOuterInv, iv2, Buffer.from([0xff]))

const hex = b => Buffer.from(b).toString('hex')
const utf8Hex = s => Buffer.from(s, 'utf8').toString('hex')

const fixtures = [
  // Published BRC-2 official vector (ReferenceRepos/BRCs/wallet/0002.md lines 114-139)
  {
    id: 'brc2-published-official-decrypt',
    capability: 'brc2_decrypt',
    provenance: 'ReferenceRepos/BRCs/wallet/0002.md lines 114-139',
    args: [hex(toBe32(brc2Priv)), hex(brc2Counterparty), utf8Hex(brc2Invoice), hex(brc2Cipher)],
    expected: { kind: 'value', value: `ok:${hex(brc2Plain)}` }
  },
  // Deterministic BRC-94 Schnorr prove + verify (Schnorr.test.ts fixed keys)
  {
    id: 'brc94-schnorr-prove-fixed',
    capability: 'schnorr_prove',
    provenance: 'ReferenceRepos/BRCs/key-derivation/0094.md + Schnorr.test.ts fixed keys',
    args: [hex(toBe32(aFixed)), hex(encodeCompressed(B)), hex(toBe32(rFixed))],
    expected: { kind: 'value', value: `ok:${hex(encodeCompressed(A))}:${hex(encodeCompressed(p.S))}:${hex(proofBin)}` }
  },
  {
    id: 'brc94-schnorr-verify-valid-98b',
    capability: 'verify_bytes',
    provenance: 'ReferenceRepos/BRCs/key-derivation/0094.md + BRC-97 98-byte wire proof',
    args: [hex(encodeCompressed(A)), hex(encodeCompressed(B)), hex(encodeCompressed(p.S)), hex(proofBin)],
    expected: { kind: 'value', value: `ok:${hex(toBe32(p.e))}` }
  },
  {
    id: 'brc94-schnorr-verify-minimal-z',
    capability: 'verify_bytes',
    provenance: 'ReferenceRepos/BRCs/wallet/0097.md variable-length big-endian z',
    args: [hex(encodeCompressed(A)), hex(encodeCompressed(B)), hex(encodeCompressed(pSmall.S)), hex(proofBinMinZ)],
    expected: { kind: 'value', value: `ok:${hex(toBe32(pSmall.e))}` }
  },
  // Tampered proof & context negatives (BRC-94)
  {
    id: 'brc94-reject-tampered-r',
    capability: 'verify_bytes',
    provenance: 'Schnorr.test.ts: tampered R',
    args: [hex(encodeCompressed(A)), hex(encodeCompressed(B)), hex(encodeCompressed(p.S)), hex(proofTamperedR)],
    expected: { kind: 'value', value: 'err:Equation1Failed' }
  },
  {
    id: 'brc94-reject-tampered-sprime',
    capability: 'verify_bytes',
    provenance: 'Schnorr.test.ts: tampered SPrime',
    args: [hex(encodeCompressed(A)), hex(encodeCompressed(B)), hex(encodeCompressed(p.S)), hex(proofTamperedSPrime)],
    expected: { kind: 'value', value: 'err:Equation1Failed' }
  },
  {
    id: 'brc94-reject-tampered-z',
    capability: 'verify_bytes',
    provenance: 'Schnorr.test.ts: tampered z',
    args: [hex(encodeCompressed(A)), hex(encodeCompressed(B)), hex(encodeCompressed(p.S)), hex(proofTamperedZ)],
    expected: { kind: 'value', value: 'err:Equation1Failed' }
  },
  {
    id: 'brc94-reject-tampered-a',
    capability: 'verify_bytes',
    provenance: 'Schnorr.test.ts: tampered A',
    args: [hex(encodeCompressed(ptAdd(A, G))), hex(encodeCompressed(B)), hex(encodeCompressed(p.S)), hex(proofBin)],
    expected: { kind: 'value', value: 'err:Equation1Failed' }
  },
  {
    id: 'brc94-reject-tampered-b',
    capability: 'verify_bytes',
    provenance: 'Schnorr.test.ts: tampered B',
    args: [hex(encodeCompressed(A)), hex(encodeCompressed(ptAdd(B, G))), hex(encodeCompressed(p.S)), hex(proofBin)],
    expected: { kind: 'value', value: 'err:Equation1Failed' }
  },
  {
    id: 'brc94-reject-eq1-ok-eq2-wrong-s',
    capability: 'verify_bytes',
    provenance: 'BRC-94 equation-2 isolation: z*G = R + e*A holds, z*B != SPrime + e*S_bad',
    args: [hex(encodeCompressed(A)), hex(encodeCompressed(B)), hex(encodeCompressed(SBad)), hex(proofBinEq2Fail)],
    expected: { kind: 'value', value: 'err:Equation2Failed' }
  },
  {
    id: 'brc69-reject-self-linkage',
    capability: 'verify_bytes',
    provenance: 'ReferenceRepos/BRCs/key-derivation/0069.md self-linkage prohibition',
    args: [hex(encodeCompressed(A)), hex(encodeCompressed(A)), hex(encodeCompressed(p.S)), hex(proofBin)],
    expected: { kind: 'value', value: 'err:SelfLinkage' }
  },
  // Invalid points, scalars, and proof widths
  {
    id: 'brc94-reject-off-curve-prover',
    capability: 'verify_bytes',
    provenance: 'BRC-94 / secp256k1 point validation on A',
    args: [hex(offCurveX5), hex(encodeCompressed(B)), hex(encodeCompressed(p.S)), hex(proofBin)],
    expected: { kind: 'value', value: 'err:BadProverKey' }
  },
  {
    id: 'brc94-reject-infinity-counterparty',
    capability: 'verify_bytes',
    provenance: 'BRC-94 / secp256k1 point validation on B',
    args: [hex(encodeCompressed(A)), hex(infinityPub), hex(encodeCompressed(p.S)), hex(proofBin)],
    expected: { kind: 'value', value: 'err:BadCounterpartyKey' }
  },
  {
    id: 'brc94-reject-hybrid-shared-secret',
    capability: 'verify_bytes',
    provenance: 'BRC-94 / secp256k1 point validation on S',
    args: [hex(encodeCompressed(A)), hex(encodeCompressed(B)), hex(hybridPub), hex(proofBin)],
    expected: { kind: 'value', value: 'err:BadSharedSecret' }
  },
  {
    id: 'brc94-reject-bad-r-prefix',
    capability: 'verify_bytes',
    provenance: 'BRC-97 counterparty proof format: R must be 33-byte compressed SEC',
    args: [hex(encodeCompressed(A)), hex(encodeCompressed(B)), hex(encodeCompressed(p.S)), hex(proofBadRPrefix)],
    expected: { kind: 'value', value: 'err:BadNoncePointR' }
  },
  {
    id: 'brc94-reject-off-curve-sprime',
    capability: 'verify_bytes',
    provenance: 'BRC-94 / secp256k1 point validation on SPrime',
    args: [hex(encodeCompressed(A)), hex(encodeCompressed(B)), hex(encodeCompressed(p.S)), hex(proofOffCurveSPrime)],
    expected: { kind: 'value', value: 'err:BadNoncePointSPrime' }
  },
  {
    id: 'brc94-reject-zero-scalar-z',
    capability: 'verify_bytes',
    provenance: 'BRC-94 response scalar lower bound z >= 1',
    args: [hex(encodeCompressed(A)), hex(encodeCompressed(B)), hex(encodeCompressed(p.S)), hex(proofZeroZ)],
    expected: { kind: 'value', value: 'err:BadResponseScalar' }
  },
  {
    id: 'brc94-reject-order-n-scalar-z',
    capability: 'verify_bytes',
    provenance: 'BRC-94 response scalar upper bound z < n',
    args: [hex(encodeCompressed(A)), hex(encodeCompressed(B)), hex(encodeCompressed(p.S)), hex(proofNModZ)],
    expected: { kind: 'value', value: 'err:BadResponseScalar' }
  },
  {
    id: 'brc94-reject-truncated-proof-66b',
    capability: 'verify_bytes',
    provenance: 'BRC-97 counterparty proof width >= 67 bytes',
    args: [hex(encodeCompressed(A)), hex(encodeCompressed(B)), hex(encodeCompressed(p.S)), hex(proofShort66)],
    expected: { kind: 'value', value: 'err:BadProofWidth' }
  },
  {
    id: 'brc94-reject-oversized-proof-99b',
    capability: 'verify_bytes',
    provenance: 'BRC-97 counterparty proof width <= 98 bytes',
    args: [hex(encodeCompressed(A)), hex(encodeCompressed(B)), hex(encodeCompressed(p.S)), hex(proofLong99)],
    expected: { kind: 'value', value: 'err:BadProofWidth' }
  },
  // End-to-end BRC-72 + BRC-94 encrypted counterparty revelation + BRC-69 child derivation
  {
    id: 'brc72-brc94-counterparty-revelation-ok',
    capability: 'cp_revelation',
    provenance: 'BRC-72 + BRC-94 + BRC-69 end-to-end decrypt, Schnorr verify, and child-key derivation',
    args: [
      hex(toBe32(vFixed)),
      hex(encodeCompressed(A)),
      hex(encodeCompressed(V)),
      hex(encodeCompressed(B)),
      utf8Hex(revTime),
      hex(encLinkageCp),
      hex(encProofCp)
    ],
    expected: { kind: 'value', value: `ok:${hex(encodeCompressed(p.S))}:${hex(expectedChildPub)}` }
  },
  {
    id: 'brc72-brc94-counterparty-tampered-ciphertext',
    capability: 'cp_revelation',
    provenance: 'BRC-72 / BRC-2 AES-256-GCM authentication tag rejection',
    args: [
      hex(toBe32(vFixed)),
      hex(encodeCompressed(A)),
      hex(encodeCompressed(V)),
      hex(encodeCompressed(B)),
      utf8Hex(revTime),
      hex(encLinkageCp),
      hex(encProofCpTampered)
    ],
    expected: { kind: 'value', value: 'err:DecryptionFailed' }
  },
  {
    id: 'brc72-brc94-counterparty-wrong-verifier',
    capability: 'cp_revelation',
    provenance: 'BRC-72 verifier identity context binding',
    args: [
      hex(toBe32(bFixed)),
      hex(encodeCompressed(A)),
      hex(encodeCompressed(V)),
      hex(encodeCompressed(B)),
      utf8Hex(revTime),
      hex(encLinkageCp),
      hex(encProofCp)
    ],
    expected: { kind: 'value', value: 'err:BadContext' }
  },
  // End-to-end BRC-72 + BRC-97 specific revelation & proof-type envelope checks
  {
    id: 'brc72-brc97-specific-proof-type-0-ok',
    capability: 'spec_revelation',
    provenance: 'BRC-72 + BRC-97 proof-type 0 (empty payload -> explicit UnverifiedSpecificLinkage)',
    args: [
      hex(toBe32(vFixed)),
      hex(encodeCompressed(A)),
      hex(encodeCompressed(V)),
      hex(encodeCompressed(B)),
      '02',
      utf8Hex('social'),
      utf8Hex('4'),
      hex(encSpecOffset),
      hex(encSpecProofZeroOk)
    ],
    expected: { kind: 'value', value: `unverified:${hex(socialOffset)}:${hex(expectedChildPub)}` }
  },
  {
    id: 'brc72-brc97-specific-proof-type-0-nonempty-rejected',
    capability: 'spec_revelation',
    provenance: 'BRC-97 proof-type 0 requires empty proof payload',
    args: [
      hex(toBe32(vFixed)),
      hex(encodeCompressed(A)),
      hex(encodeCompressed(V)),
      hex(encodeCompressed(B)),
      '02',
      utf8Hex('social'),
      utf8Hex('4'),
      hex(encSpecOffset),
      hex(encSpecProofZeroNonEmpty)
    ],
    expected: { kind: 'value', value: 'err:BadProofPayload' }
  },
  {
    id: 'brc72-brc97-specific-proof-type-1-unsupported',
    capability: 'spec_revelation',
    provenance: 'BRC-97 reserved proof-type 1 fails explicitly',
    args: [
      hex(toBe32(vFixed)),
      hex(encodeCompressed(A)),
      hex(encodeCompressed(V)),
      hex(encodeCompressed(B)),
      '02',
      utf8Hex('social'),
      utf8Hex('4'),
      hex(encSpecOffset),
      hex(encSpecProofType1)
    ],
    expected: { kind: 'value', value: 'err:UnsupportedProofType' }
  },
  {
    id: 'brc72-brc97-specific-proof-type-255-unsupported',
    capability: 'spec_revelation',
    provenance: 'BRC-97 reserved proof-type 255 fails explicitly',
    args: [
      hex(toBe32(vFixed)),
      hex(encodeCompressed(A)),
      hex(encodeCompressed(V)),
      hex(encodeCompressed(B)),
      '02',
      utf8Hex('social'),
      utf8Hex('4'),
      hex(encSpecOffset),
      hex(encSpecProofType255)
    ],
    expected: { kind: 'value', value: 'err:UnsupportedProofType' }
  }
]

const outDir = dirname(fileURLToPath(import.meta.url))
const outPath = join(outDir, 'fixtures.jsonl')
writeFileSync(outPath, fixtures.map(f => JSON.stringify(f)).join('\n') + '\n', 'utf8')
console.log(`Wrote ${fixtures.length} key-linkage fixtures to ${outPath}`)
