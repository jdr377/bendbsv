import { createECDH, createHash, createPrivateKey, createSign } from 'node:crypto'
import { paymentFixture } from '../private-overlays/verified_funding.mjs'
import { chainView, packagePolicy } from '../graph-sync/mined_output.mjs'

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n
const HALF_N = N >> 1n
const toHex = bytes => Buffer.from(bytes).toString('hex')

function pubCompressed(priv) {
  const e = createECDH('secp256k1')
  e.setPrivateKey(priv)
  return e.getPublicKey(null, 'compressed')
}

function encodeDerInt(big) {
  let hex = big.toString(16)
  if (hex.length % 2) hex = '0' + hex
  let buf = Buffer.from(hex, 'hex')
  if (buf[0] & 0x80) buf = Buffer.concat([Buffer.of(0), buf])
  return Buffer.concat([Buffer.of(0x02, buf.length), buf])
}

function normalizeLowSDer(der) {
  let pos = 2
  const rLen = der[pos + 1]
  const r = BigInt('0x' + der.subarray(pos + 2, pos + 2 + rLen).toString('hex'))
  pos += 2 + rLen
  const sLen = der[pos + 1]
  let s = BigInt('0x' + der.subarray(pos + 2, pos + 2 + sLen).toString('hex'))
  if (s > HALF_N) s = N - s
  const rEnc = encodeDerInt(r)
  const sEnc = encodeDerInt(s)
  return Buffer.concat([Buffer.of(0x30, rEnc.length + sEnc.length), rEnc, sEnc])
}

function signLowS(priv32, msg) {
  const sec1 = Buffer.concat([
    Buffer.from('302e0201010420', 'hex'),
    priv32,
    Buffer.from('a00706052b8104000a', 'hex'),
  ])
  const keyObj = createPrivateKey({ key: sec1, format: 'der', type: 'sec1' })
  return normalizeLowSDer(createSign('sha256').update(msg).sign(keyObj))
}

function output(satoshis, lockingScript) {
  const amount = Buffer.alloc(8)
  amount.writeBigUInt64LE(BigInt(satoshis))
  return Buffer.concat([amount, Buffer.of(lockingScript.length), lockingScript])
}

export function gateCases(bend, { list, items, u64 }) {
  function unwrap(result, extract) {
    if (result.$ === 'Done') return extract(result.value)
    const tags = []
    for (let error = result.error; error; error = error.error) tags.push(error.$)
    return tags.slice(0, 4).join('/')
  }
  const bytesHex = xs => toHex(items(xs))
  const none = { $: 'None' }
  const some = value => ({ $: 'Some', value })
  const pass = { $: 'EvalPass' }
  const fail = (index, shortfall = none) => ({ $: 'EvalFail', index, shortfall })
  const indet = index => ({ $: 'EvalIndeterminate', index })
  const maxU64 = { $: 'U64', lo: 0xffffffff, hi: 0xffffffff }

  // Published BRC-190 Test Vector 1: 351-byte canonical manifest & exact SHA-256
  const manifestCanonical = Buffer.from(
    '{"counter":7,"holder":"@crumbs@nexus.app","roles":{"on":true,"rarity":{"admin":"Exotic","member":"Common","mod":"Rare"}},"room":"room:nexus.app/naka-motor-club","signedAt":921600,"token":{"assets":[{"id":"4449436086e3cd58b73508aa498d886f62a5e88a049d3e27d49d2c9b90add05a_0","protocol":"1sat"}],"mode":"any","on":true},"ungateBurn":"100000","version":1}',
    'utf8'
  )
  const publishedManifestSha256 = '75e2c17e9f7b5d2a62ce5a6c3dbe8461b64c69c4eda226a69755e7794ba50a17'
  const holderPriv = Buffer.alloc(32, 0x31)
  const holderPub = pubCompressed(holderPriv)
  const manifestSig = signLowS(holderPriv, manifestCanonical)
  const manifestTampered = Buffer.from(manifestCanonical.toString('utf8').replace('"counter":7', '"counter":8'), 'utf8')

  // BRC-190 §4.1 bidirectional holding-key declaration
  const idPriv = Buffer.alloc(32, 0x41)
  const idPub = pubCompressed(idPriv)
  const holdPriv = Buffer.alloc(32, 0x52)
  const holdPub = pubCompressed(holdPriv)
  const idStmt = Buffer.from('{"handle":"@alice@nexus.app","holdingKey":"' + toHex(holdPub) + '"}', 'utf8')
  const holdStmt = Buffer.from('{"handle":"@alice@nexus.app","consent":true}', 'utf8')
  const sigById = signLowS(idPriv, idStmt)
  const sigByHold = signLowS(holdPriv, holdStmt)

  // BRC-190 §2.4 provably unspendable ungating burn vs spendable P2PKH
  const opReturnScript = Buffer.concat([Buffer.of(0x6a, 0x04), Buffer.from('burn')])
  const opFalseReturnScript = Buffer.concat([Buffer.of(0x00, 0x6a, 0x04), Buffer.from('burn')])
  const p2pkhScript = Buffer.concat([Buffer.of(0x76, 0xa9, 0x14), Buffer.alloc(20, 0xaa), Buffer.of(0x88, 0xac)])
  const change = output(500, Buffer.of(0x51))
  const burnSats = 1500
  const txBurnOpReturn = paymentFixture([change, output(burnSats, opReturnScript)])
  const txBurnFalseReturn = paymentFixture([change, output(burnSats, opFalseReturnScript)])
  const txBurnSpendable = paymentFixture([change, output(burnSats, p2pkhScript)])

  function checkBurn(vector, claimed = burnSats, required = burnSats, anchor = vector.anchor) {
    const pt = { $: 'Outpoint', txid: list(vector.id), vout: 1 }
    return unwrap(
      bend.verify_ungate_burn(pt, u64(claimed), u64(required), list(vector.v2),
        chainView(vector.header, anchor, 100, { list, u64 }), packagePolicy(u64)),
      out => [bytesHex(out.outpoint.txid), out.satoshis.lo, bytesHex(out.locking_script)]
    )
  }

  function evalVerdict(v) {
    return [v.outcome.$, v.condition.$ === 'Some' ? v.condition.value.$ : null, v.index, v.shortfall.$ === 'Some' ? v.shortfall.value : null]
  }

  return [
    // Published Test Vector 1: 351-byte manifest canonical SHA-256 & ECDSA signature
    ['brc190-manifest-published-sha256', unwrap(bend.gate_manifest_digest(list(manifestCanonical)), bytesHex), publishedManifestSha256],
    ['brc190-manifest-sig-valid', unwrap(bend.verify_gate_manifest_signature(list(manifestCanonical), list(manifestSig), list(holderPub)), bytesHex), publishedManifestSha256],
    ['brc190-manifest-sig-tampered', unwrap(bend.verify_gate_manifest_signature(list(manifestTampered), list(manifestSig), list(holderPub)), bytesHex), 'GateManifestSignatureInvalid'],
    ['brc190-manifest-sig-nonbyte', unwrap(bend.verify_gate_manifest_signature(list([256, ...manifestCanonical.subarray(1)]), list(manifestSig), list(holderPub)), bytesHex), 'GateBadBytes'],

    // Manifest admission rules (§§2.1, 2.3)
    ['brc190-admission-valid-counter-advance', bend.gate_manifest_admission(1, u64(8), some(u64(7)), 16, true).$, 'GateAdmissionAccepted'],
    ['brc190-admission-unknown-version-indeterminate', bend.gate_manifest_admission(2, u64(8), some(u64(7)), 1, true).$, 'GateAdmissionIndeterminate'],
    ['brc190-admission-bad-sig-indeterminate', bend.gate_manifest_admission(1, u64(8), some(u64(7)), 1, false).$, 'GateAdmissionIndeterminate'],
    ['brc190-admission-over-16-rejected', bend.gate_manifest_admission(1, u64(8), some(u64(7)), 17, true).$, 'GateAdmissionRejected'],
    ['brc190-admission-replay-counter-rejected', bend.gate_manifest_admission(1, u64(7), some(u64(7)), 1, true).$, 'GateAdmissionRejected'],

    // Published Test Vector 2: Ordering (ban -> renounce -> vouch -> quorum -> token -> timelock -> fee)
    ['brc190-order-renounce-before-token', evalVerdict(bend.evaluate_gate_conditions(pass, fail(0), pass, pass, fail(0), pass, pass, true)), ['GateFails', 'CondRenounce', 0, null]],
    ['brc190-order-ban-before-renounce', evalVerdict(bend.evaluate_gate_conditions(fail(0), fail(0), pass, pass, fail(0), pass, pass, true)), ['GateFails', 'CondBan', 0, null]],
    ['brc190-order-indeterminate-preserved', evalVerdict(bend.evaluate_gate_conditions(pass, pass, pass, pass, indet(0), pass, pass, true)), ['GateIndeterminate', 'CondToken', 0, null]],
    ['brc190-order-all-pass-qualifies', evalVerdict(bend.evaluate_gate_conditions(pass, pass, pass, pass, pass, pass, pass, true)), ['GateQualifies', null, 0, null]],

    // Published Test Vector 3: Exact decimal string arithmetic and comparison
    ['brc190-decimal-01-plus-02-meets-03', unwrap(bend.decimal_sum_ge_str('0.1', '0.2', '0.3'), v => v), true],
    ['brc190-decimal-029999999999999998-fails-03', unwrap(bend.decimal_ge_str('0.29999999999999998', '0.3'), v => v), false],
    ['brc190-decimal-trailing-zeros-equal', unwrap(bend.decimal_ge_str('21.8000', '21.8'), v => v), true],
    ['brc190-decimal-carry-across-point', unwrap(bend.decimal_sum_ge_str('9.95', '0.05', '10'), v => v), true],
    ['brc190-decimal-rejects-exponent', unwrap(bend.decimal_ge_str('1e5', '100'), v => v), 'GateInvalidDecimal'],
    ['brc190-decimal-rejects-trailing-dot', unwrap(bend.decimal_ge_str('10.', '10'), v => v), 'GateInvalidDecimal'],

    // Published Test Vector 4: Third-party shortfall disclosure redaction (§3.3)
    ['brc190-disclosure-self-shows-shortfall', evalVerdict(bend.evaluate_gate_conditions(pass, pass, pass, pass, fail(0, some('12.32/21.8')), pass, pass, true)), ['GateFails', 'CondToken', 0, '12.32/21.8']],
    ['brc190-disclosure-third-party-redacts-shortfall', evalVerdict(bend.evaluate_gate_conditions(pass, pass, pass, pass, fail(0, some('12.32/21.8')), pass, pass, false)), ['GateFails', 'CondToken', 0, null]],

    // Manifest strictness partial order & renounce sign inversion & 1,008-block notice (§§2.4–2.5)
    ['brc190-vouch-any-grow-looser', bend.vouch_no_stricter(true, true, { $: 'ModeAny' }, { $: 'ModeAny' }, { $: 'SetSuperset' }), true],
    ['brc190-vouch-any-shrink-stricter', bend.vouch_no_stricter(true, true, { $: 'ModeAny' }, { $: 'ModeAny' }, { $: 'SetSubset' }), false],
    ['brc190-renounce-any-grow-stricter', bend.renounce_no_stricter(true, true, { $: 'ModeAny' }, { $: 'ModeAny' }, { $: 'SetSuperset' }), false],
    ['brc190-renounce-any-shrink-looser', bend.renounce_no_stricter(true, true, { $: 'ModeAny' }, { $: 'ModeAny' }, { $: 'SetSubset' }), true],
    ['brc190-renounce-all-shrink-stricter', bend.renounce_no_stricter(true, true, { $: 'ModeAll' }, { $: 'ModeAll' }, { $: 'SetSubset' }), false],
    ['brc190-notice-immediate-when-looser', unwrap(bend.gate_change_notice_ok(true, false, u64(921600), none), () => 'ok'), 'ok'],
    ['brc190-notice-1008-exact-ok', unwrap(bend.gate_change_notice_ok(false, false, u64(921600), some(u64(922608))), () => 'ok'), 'ok'],
    ['brc190-notice-1007-rejected', unwrap(bend.gate_change_notice_ok(false, false, u64(921600), some(u64(922607))), () => 'ok'), 'GateNoticeTooShort'],
    ['brc190-notice-lowered-burn-needs-1008', unwrap(bend.gate_change_notice_ok(true, true, u64(921600), some(u64(922607))), () => 'ok'), 'GateNoticeTooShort'],
    ['brc190-notice-overflow-rejected', unwrap(bend.gate_change_notice_ok(false, false, maxU64, some(maxU64)), () => 'ok'), 'GateOverflow'],

    // Bidirectional holding-key declaration (§4.1)
    ['brc190-holding-bidirectional-valid', unwrap(bend.verify_holding_key_declaration(list(idPub), list(holdPub), list(idStmt), list(sigById), list(holdStmt), list(sigByHold)), () => 'ok'), 'ok'],
    ['brc190-holding-missing-consent-sig-rejected', unwrap(bend.verify_holding_key_declaration(list(idPub), list(holdPub), list(idStmt), list(sigById), list(holdStmt), list(sigById)), () => 'ok'), 'GateHoldingConsentSigInvalid'],
    ['brc190-holding-bad-identity-sig-rejected', unwrap(bend.verify_holding_key_declaration(list(idPub), list(holdPub), list(idStmt), list(sigByHold), list(holdStmt), list(sigByHold)), () => 'ok'), 'GateHoldingIdentitySigInvalid'],

    // Provably unspendable ungating burn verification (§2.4)
    ['brc190-burn-op-return-valid', checkBurn(txBurnOpReturn), [toHex(txBurnOpReturn.id), burnSats, toHex(opReturnScript)]],
    ['brc190-burn-op-false-return-valid', checkBurn(txBurnFalseReturn), [toHex(txBurnFalseReturn.id), burnSats, toHex(opFalseReturnScript)]],
    ['brc190-burn-p2pkh-spendable-rejected', checkBurn(txBurnSpendable), 'GateBurnSpendableScript'],
    ['brc190-burn-insufficient-sats-rejected', checkBurn(txBurnOpReturn, burnSats - 1, burnSats), 'GateBurnInsufficient'],
    ['brc190-burn-untrusted-anchor-rejected', checkBurn(txBurnOpReturn, burnSats, burnSats, null), 'GateBurnEvidenceFailed/OutpointEvidencePackage/UntrustedAnchor'],
  ]
}
