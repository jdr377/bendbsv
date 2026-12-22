// Independent JS & wallet-kit consumer check for BRC-43 end-to-end acceptance.
// Consumes only the public @bendbsv/core and @bendbsv/wallet-kit packages.
import assert from 'node:assert/strict';
import { createCipheriv, createDecipheriv, createHash, createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as core from '@bendbsv/core/consumer';
import * as wallet from '@bendbsv/core/wallet';
import { createLocalKeyProvider, createCompanionSignerDevice } from '@bendbsv/wallet-kit';

const bytes = (h) => Buffer.from(h, 'hex');
const hex = (b) => Buffer.from(b).toString('hex');
const sha = (b) => createHash('sha256').update(b).digest();
const hash256 = (b) => sha(sha(b));
const spkiPub = (sec) => createPublicKey({
  format: 'der',
  type: 'spki',
  key: Buffer.concat([bytes('3036301006072a8648ce3d020106052b8104000a032200'), sec]),
});

const { cases, signatures, examples, walletChecks } = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const STATUS_NAMES = {
  0: 'ok',
  1: 'bad-argument',
  24: 'crypto-invalid',
  29: 'invalid-format',
  37: 'permission-denied',
};

// 1. Shared independent-oracle corpus through @bendbsv/core/wallet brc43Derive
let jsCases = 0;
for (const c of cases) {
  if (c.js_skip) continue;
  const counterparty = c.cp_mode === 0 ? 'self'
    : c.cp_mode === 1 ? 'anyone'
    : bytes(c.cp_pub);
  const res = wallet.brc43Derive({
    securityLevel: c.level,
    protocolName: c.proto_str,
    keyId: c.kid_str,
    counterparty,
    forSelf: Boolean(c.for_self),
    wantPrivate: Boolean(c.want_priv),
    privateKey: bytes(c.sk),
  });
  assert.equal(res.status, STATUS_NAMES[c.status], `${c.id}: status`);
  if (c.status !== 0) {
    assert.deepEqual(Object.keys(res), ['status'], `${c.id}: no extra fields on failure`);
  } else {
    const field = c.want_priv ? 'privateKey' : 'publicKey';
    assert.deepEqual(Object.keys(res).sort(), [field, 'status'], `${c.id}: exact result shape`);
    assert.equal(hex(res[field]), c.want, `${c.id}: expected derived key`);
  }
  console.log('PASS', c.id);
  jsCases += 1;
}

// 2. JS-specific boundary controls (unpaired surrogates, bad counterparty, bad level/flags)
const sk2 = bytes(examples.alicePriv);
const pubBob = bytes(examples.bobPub);
assert.equal(wallet.brc43Derive({
  securityLevel: 0, protocolName: 'hello\ud800world', keyId: '1', counterparty: 'self', privateKey: sk2,
}).status, 'bad-argument', 'js-surrogate-protocol');
assert.equal(wallet.brc43Derive({
  securityLevel: 0, protocolName: 'hello world', keyId: 'a\ud800b', counterparty: 'self', privateKey: sk2,
}).status, 'bad-argument', 'js-surrogate-keyid');
assert.equal(wallet.brc43Derive({
  securityLevel: 3, protocolName: 'hello world', keyId: '1', counterparty: 'self', privateKey: sk2,
}).status, 'bad-argument', 'js-level-3');
assert.equal(wallet.brc43Derive({
  securityLevel: 2, protocolName: 'hello world', keyId: '1', counterparty: new Uint8Array(32), privateKey: sk2,
}).status, 'bad-argument', 'js-short-explicit-cp');
console.log('PASS js-surface-boundaries');

// 3. All 3 BRC-43 Worked Examples end-to-end (lines 69-93)
// Example 1: level 0, "Hello World" -> 0-hello world-1, self, symmetric encryption roundtrip
{
  const alicePriv = bytes(examples.alicePriv);
  const pubSender = wallet.brc43Derive({
    securityLevel: 0, protocolName: 'Hello World', keyId: '1',
    counterparty: 'self', forSelf: false, wantPrivate: false, privateKey: alicePriv,
  });
  const pubSelf = wallet.brc43Derive({
    securityLevel: 0, protocolName: '  HELLO WORLD  ', keyId: '1',
    counterparty: 'self', forSelf: true, wantPrivate: false, privateKey: alicePriv,
  });
  const privChild = wallet.brc43Derive({
    securityLevel: 0, protocolName: 'Hello World', keyId: '1',
    counterparty: 'self', forSelf: true, wantPrivate: true, privateKey: alicePriv,
  });
  assert.equal(pubSender.status, 'ok');
  assert.equal(pubSelf.status, 'ok');
  assert.equal(privChild.status, 'ok');
  assert.equal(hex(pubSender.publicKey), examples.ex1Pub);
  assert.equal(hex(pubSelf.publicKey), examples.ex1Pub);
  assert.equal(hex(privChild.privateKey), examples.ex1Priv);
  assert.equal(hex(core.publicKeyFromPrivate(privChild.privateKey).publicKey), examples.ex1Pub);
  // Symmetric encryption using derived child key material (illustrative BRC-2 step)
  const symKey = sha(privChild.privateKey);
  const iv = Buffer.alloc(12, 7);
  const cipher = createCipheriv('aes-256-gcm', symKey, iv);
  const pt = Buffer.from('brc43-example-1-self-encrypt');
  const ct = Buffer.concat([cipher.update(pt), cipher.final()]);
  const tag = cipher.getAuthTag();
  const decipher = createDecipheriv('aes-256-gcm', symKey, iv);
  decipher.setAuthTag(tag);
  assert.deepEqual(Buffer.concat([decipher.update(ct), decipher.final()]), pt);
  console.log('PASS example-1-self-encrypt');
}

// Example 2: level 1, "Document Signing" -> 1-document signing-1, anyone (scalar 1)
{
  const alicePriv = bytes(examples.alicePriv);
  const alicePub = bytes(examples.alicePub);
  const onePriv = bytes('00'.repeat(31) + '01');
  const msg = Buffer.from(examples.ex2Message);
  const digest = sha(msg);
  const aliceChildPriv = wallet.brc43Derive({
    securityLevel: 1, protocolName: 'Document Signing', keyId: '1',
    counterparty: 'anyone', forSelf: true, wantPrivate: true, privateKey: alicePriv,
  });
  const anyoneChildPub = wallet.brc43Derive({
    securityLevel: 1, protocolName: '  document signing ', keyId: '1',
    counterparty: alicePub, forSelf: false, wantPrivate: false, privateKey: onePriv,
  });
  assert.equal(aliceChildPriv.status, 'ok');
  assert.equal(anyoneChildPub.status, 'ok');
  assert.equal(hex(anyoneChildPub.publicKey), examples.ex2Pub);
  assert.equal(hex(core.publicKeyFromPrivate(aliceChildPriv.privateKey).publicKey), examples.ex2Pub);
  const jsSig = core.ecdsaSign(digest, aliceChildPriv.privateKey, { lowS: true });
  assert.equal(jsSig.status, 'ok');
  assert.equal(hex(jsSig.signature), signatures['ex2-anyone-priv'], 'C and JS deterministic sig match');
  assert(verify('sha256', msg, spkiPub(anyoneChildPub.publicKey), jsSig.signature), 'OpenSSL verifies ex2');
  assert(!verify('sha256', msg, spkiPub(alicePub), jsSig.signature), 'master key must not verify ex2');
  assert(!verify('sha256', Buffer.from(examples.ex2Message + '!'), spkiPub(anyoneChildPub.publicKey), jsSig.signature));
  console.log('PASS example-2-anyone-sign');
}

// Example 3: level 2, "Private Document Signing" -> 2-private document signing-1337, explicit Bob
{
  const alicePriv = bytes(examples.alicePriv);
  const alicePub = bytes(examples.alicePub);
  const bobPriv = bytes(examples.bobPriv);
  const charliePriv = bytes(examples.charliePriv);
  const msg = Buffer.from(examples.ex3Message);
  const digest = sha(msg);
  const aliceChildPriv = wallet.brc43Derive({
    securityLevel: 2, protocolName: 'Private Document Signing', keyId: '1337',
    counterparty: pubBob, forSelf: true, wantPrivate: true, privateKey: alicePriv,
  });
  const bobChildPub = wallet.brc43Derive({
    securityLevel: 2, protocolName: 'PRIVATE DOCUMENT SIGNING', keyId: '1337',
    counterparty: alicePub, forSelf: false, wantPrivate: false, privateKey: bobPriv,
  });
  const charlieChildPub = wallet.brc43Derive({
    securityLevel: 2, protocolName: 'Private Document Signing', keyId: '1337',
    counterparty: alicePub, forSelf: false, wantPrivate: false, privateKey: charliePriv,
  });
  assert.equal(aliceChildPriv.status, 'ok');
  assert.equal(bobChildPub.status, 'ok');
  assert.equal(charlieChildPub.status, 'ok');
  assert.equal(hex(bobChildPub.publicKey), examples.ex3Pub);
  assert.notEqual(hex(charlieChildPub.publicKey), examples.ex3Pub);
  const jsSig = core.ecdsaSign(digest, aliceChildPriv.privateKey, { lowS: true });
  assert.equal(jsSig.status, 'ok');
  assert.equal(hex(jsSig.signature), signatures['ex3-explicit-priv'], 'C and JS deterministic sig match');
  assert(verify('sha256', msg, spkiPub(bobChildPub.publicKey), jsSig.signature), 'Bob verifies ex3');
  assert(!verify('sha256', msg, spkiPub(charlieChildPub.publicKey), jsSig.signature), 'Charlie cannot verify ex3');
  assert(!verify('sha256', msg, spkiPub(alicePub), jsSig.signature), 'master key must not verify ex3');
  console.log('PASS example-3-explicit-sign');
}

// 4. Real downstream @bendbsv/wallet-kit consumption (Local AND Companion signers)
const lockP2pkh = (pub) => Buffer.concat([
  bytes('76a914'), createHash('ripemd160').update(sha(pub)).digest(), bytes('88ac'),
]);
const version = bytes('02000000');
const input = bytes('22'.repeat(32) + '00000000');
const seq = bytes('ffffffff');
const output = bytes('84030000000000000151');
const locktime = bytes('00000000');
const draftTx = Buffer.concat([version, bytes('01'), input, bytes('00'), seq, bytes('01'), output, locktime]);

const payer = createLocalKeyProvider({ identityPriv: bytes(examples.alicePriv) });
const providers = [
  ['local', createLocalKeyProvider({ identityPriv: bytes(examples.bobPriv) })],
  ['companion', createCompanionSignerDevice({ identityPriv: bytes(examples.bobPriv), confirmSpend: () => true })],
];

for (const [label, payee] of providers) {
  // Normalization equivalence through wallet signer
  const kCanon = payee.derivePublicKey({
    securityLevel: 2, protocolName: 'keyring', keyId: 'A-a', counterparty: 'self', forSelf: false,
  });
  const kKelvin = payee.derivePublicKey({
    securityLevel: 2, protocolName: '\u00a0\u212aEYRING\u3000', keyId: 'A-a', counterparty: 'self', forSelf: false,
  });
  assert.equal(hex(kCanon), walletChecks.kelvinPub, `${label}: canonical keyring`);
  assert.equal(hex(kKelvin), walletChecks.kelvinPub, `${label}: kelvin trim+lowercase equivalence`);

  // Exact Key ID preservation (composed vs decomposed)
  const kComp = payee.derivePublicKey({
    securityLevel: 2, protocolName: '  Payments ', keyId: '\u00e9', counterparty: 'self', forSelf: false,
  });
  const kDecomp = payee.derivePublicKey({
    securityLevel: 2, protocolName: 'payments', keyId: 'e\u0301', counterparty: 'self', forSelf: false,
  });
  assert.equal(hex(kComp), walletChecks.composedPub, `${label}: composed keyId`);
  assert.equal(hex(kDecomp), walletChecks.decomposedPub, `${label}: decomposed keyId`);
  assert.notEqual(hex(kComp), hex(kDecomp), `${label}: composed != decomposed`);

  // Level-2 explicit counterparty derivation + real ForkID P2PKH spend verified in OpenSSL
  const remotePub = payer.derivePublicKey({
    securityLevel: 2, protocolName: '  Secure Chat ', keyId: 'k-1',
    counterparty: payee.identityPub, forSelf: false,
  });
  const localPub = payee.derivePublicKey({
    securityLevel: 2, protocolName: '\u00a0SECURE CHAT\u3000', keyId: 'k-1',
    counterparty: payer.identityPub, forSelf: true,
  });
  assert.equal(hex(remotePub), walletChecks.spendPub, `${label}: bilateral BRC-43 remote`);
  assert.equal(hex(localPub), walletChecks.spendPub, `${label}: bilateral BRC-43 local`);

  const sourceScript = lockP2pkh(remotePub);
  const spendReq = {
    draftTx,
    inputIndex: 0,
    sourceSatoshis: 1000n,
    sourceLockingScript: sourceScript,
    derivation: {
      securityLevel: 2,
      protocolName: '\u00a0SECURE CHAT\u3000',
      keyId: 'k-1',
      counterparty: payer.identityPub,
    },
  };
  const signed = payee.signInput(spendReq);
  assert.equal(signed.status, 'ok', `${label}: signInput`);
  const script = Buffer.from(signed.unlockingScript);
  assert.equal(hex(script.subarray(-33)), walletChecks.spendPub, `${label}: unlocking pubkey`);
  const preimage = Buffer.concat([
    version, hash256(input), hash256(seq), input, bytes('19'), sourceScript,
    bytes('e803000000000000'), seq, hash256(output), locktime, bytes('41000000'),
  ]);
  const sig = script.subarray(1, script[0]);
  assert(verify('sha256', sha(preimage), spkiPub(remotePub), sig), `${label}: ForkID OpenSSL verify`);
  assert(!verify('sha256', sha(preimage), spkiPub(payee.identityPub), sig), `${label}: master key must not verify`);

  // Negative signer controls: changed keyId, wrong protocol, BRC-44 reserved namespaces
  assert.deepEqual(
    payee.signInput({ ...spendReq, derivation: { ...spendReq.derivation, keyId: 'k-2' } }),
    { status: 'signer-key-mismatch' },
    `${label}: changed keyId refused`,
  );
  assert.deepEqual(
    payee.signInput({ ...spendReq, derivation: { ...spendReq.derivation, protocolName: '  3241645161D8 ' } }),
    { status: 'permission-denied' },
    `${label}: padded BRC-29 private spend refused via BRC-43/44`,
  );
  assert.deepEqual(
    payee.signInput({ ...spendReq, derivation: { ...spendReq.derivation, protocolName: '  AdMiN secret ' } }),
    { status: 'invalid-format' },
    `${label}: admin namespace refused`,
  );
  assert.deepEqual(
    payee.signInput({ ...spendReq, derivation: { ...spendReq.derivation, protocolName: 'p nosend lifecycle' } }),
    { status: 'permission-denied' },
    `${label}: reserved p prefix refused`,
  );
  // Public derivation for BRC-29 namespace remains permitted (both targets)
  const brc29Pub = payee.derivePublicKey({
    securityLevel: 2, protocolName: '  3241645161D8 ', keyId: 'pref suff',
    counterparty: payer.identityPub, forSelf: true,
  });
  assert.equal(hex(brc29Pub), walletChecks.brc29Pub, `${label}: BRC-29 public target allowed`);
  console.log(`PASS wallet-${label}`);
}

console.log(`WALLET_BRC43_OK js_cases=${jsCases} examples=3 providers=local,companion`);
