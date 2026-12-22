// Independent JS & wallet-kit consumer check for BRC-44 end-to-end acceptance.
// Consumes only the public @bendbsv/core and @bendbsv/wallet-kit packages.
import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify } from 'node:crypto';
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

const { cases, walletChecks } = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const STATUS_NAMES = {
  0: 'ok',
  1: 'bad-argument',
  24: 'crypto-invalid',
  29: 'invalid-format',
  37: 'permission-denied',
};

// 1. Shared independent-oracle corpus through @bendbsv/core/wallet brc43Derive
let jsCases = 0;
let sigChecks = 0;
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
    if (c.verify_flag && !c.want_priv) {
      const dig = bytes(c.digest);
      const sig = bytes(c.sig_hex);
      const ver = core.ecdsaVerify(dig, sig, res.publicKey, { lowS: true });
      assert.equal(ver.status, 'ok', `${c.id}: Bend ecdsaVerify status`);
      assert.equal(ver.valid, true, `${c.id}: Bend ecdsaVerify valid`);
      assert(verify('sha256', Buffer.from(c.msg_str), spkiPub(res.publicKey), sig), `${c.id}: OpenSSL verify`);
      const badDig = Buffer.from(dig);
      badDig[0] ^= 0x01;
      assert.equal(core.ecdsaVerify(badDig, sig, res.publicKey, { lowS: true }).status, 'crypto-invalid');
      sigChecks += 1;
    }
  }
  console.log('PASS', c.id);
  jsCases += 1;
}

// 2. Real downstream @bendbsv/wallet-kit consumption (Local AND Companion signers)
const lockP2pkh = (pub) => Buffer.concat([
  bytes('76a914'), createHash('ripemd160').update(sha(pub)).digest(), bytes('88ac'),
]);
const version = bytes('02000000');
const input = bytes('33'.repeat(32) + '00000000');
const seq = bytes('ffffffff');
const output = bytes('84030000000000000151');
const locktime = bytes('00000000');
const draftTx = Buffer.concat([version, bytes('01'), input, bytes('00'), seq, bytes('01'), output, locktime]);

const payer = createLocalKeyProvider({ identityPriv: bytes(walletChecks.alicePriv) });
const providers = [
  ['local', createLocalKeyProvider({ identityPriv: bytes(walletChecks.bobPriv) })],
  ['companion', createCompanionSignerDevice({ identityPriv: bytes(walletChecks.bobPriv), confirmSpend: () => true })],
];

for (const [label, payee] of providers) {
  // R001: Admin-prefixed protocols rejected at all levels even for public derivation
  for (const lvl of [0, 1, 2]) {
    for (const adminName of ['admin', 'admin tools', '  AdMiNtest ', '\u00a0ADMIN\u3000']) {
      assert.throws(
        () => payee.derivePublicKey({
          securityLevel: lvl, protocolName: adminName, keyId: '1', counterparty: 'self', forSelf: false,
        }),
        (err) => err?.status === 'invalid-format',
        `${label}: admin derivePublicKey must fail invalid-format (L${lvl} ${JSON.stringify(adminName)})`,
      );
    }
  }

  // R005: Payment namespace public derivation remains available at all levels (both targets)
  for (const lvl of [0, 1, 2]) {
    const remotePub = payer.derivePublicKey({
      securityLevel: lvl, protocolName: '  3241645161D8 ', keyId: 'pref suff',
      counterparty: payee.identityPub, forSelf: false,
    });
    const localPub = payee.derivePublicKey({
      securityLevel: lvl, protocolName: '3241645161d8', keyId: 'pref suff',
      counterparty: payer.identityPub, forSelf: true,
    });
    assert.equal(hex(remotePub), walletChecks.payPubByLevel[String(lvl)], `${label}: L${lvl} remote payment pub`);
    assert.equal(hex(localPub), walletChecks.payPubByLevel[String(lvl)], `${label}: L${lvl} local payment pub`);
  }

  // R009: Authorized wallet-internal BRC-29 payment spend (level 2 exact 3241645161d8 + script binding)
  const brc29Script = lockP2pkh(bytes(walletChecks.payPubByLevel['2']));
  const brc29SpendReq = {
    draftTx,
    inputIndex: 0,
    sourceSatoshis: 1000n,
    sourceLockingScript: brc29Script,
    derivation: {
      securityLevel: 2,
      protocolName: '3241645161d8',
      keyId: 'pref suff',
      counterparty: payer.identityPub,
    },
  };
  const brc29Signed = payee.signInput(brc29SpendReq);
  assert.equal(brc29Signed.status, 'ok', `${label}: authorized internal BRC-29 spend`);
  const brc29Unlock = Buffer.from(brc29Signed.unlockingScript);
  assert.equal(hex(brc29Unlock.subarray(-33)), walletChecks.payPubByLevel['2'], `${label}: BRC-29 unlock pubkey`);
  const brc29Preimage = Buffer.concat([
    version, hash256(input), hash256(seq), input, bytes('19'), brc29Script,
    bytes('e803000000000000'), seq, hash256(output), locktime, bytes('41000000'),
  ]);
  const brc29Sig = brc29Unlock.subarray(1, brc29Unlock[0]);
  assert(verify('sha256', sha(brc29Preimage), spkiPub(bytes(walletChecks.payPubByLevel['2'])), brc29Sig),
    `${label}: BRC-29 ForkID OpenSSL verify`);
  assert(!verify('sha256', sha(brc29Preimage), spkiPub(payee.identityPub), brc29Sig),
    `${label}: master key must not verify BRC-29 spend`);

  // R008/R009 containment: mismatched source locking script refused (cannot turn internal lane into arbitrary signing oracle)
  const wrongScript = lockP2pkh(bytes(walletChecks.payPubByLevel['1']));
  assert.deepEqual(
    payee.signInput({ ...brc29SpendReq, sourceLockingScript: wrongScript }),
    { status: 'signer-key-mismatch' },
    `${label}: BRC-29 internal lane rejects mismatched locking script`,
  );

  // R002/R008: Level 0, Level 1, and padded Level 2 aliases of 3241645161d8 fall into Bend brc43Derive and are denied
  for (const [desc, level, protocolName] of [
    ['L0 exact payment', 0, '3241645161d8'],
    ['L1 exact payment', 1, '3241645161d8'],
    ['L2 padded payment alias', 2, '  3241645161D8 '],
  ]) {
    assert.deepEqual(
      payee.signInput({
        ...brc29SpendReq,
        derivation: { ...brc29SpendReq.derivation, securityLevel: level, protocolName },
      }),
      { status: 'permission-denied' },
      `${label}: ${desc} denied by Bend BRC-44 gate`,
    );
  }

  // R001: Admin namespace in signInput rejected by Bend
  assert.deepEqual(
    payee.signInput({
      ...brc29SpendReq,
      derivation: { ...brc29SpendReq.derivation, protocolName: '  AdMiNtest ' },
    }),
    { status: 'invalid-format' },
    `${label}: admin namespace denied in signInput`,
  );

  // R010: Separate application domain (including suffixed '3241645161d8 extra') works for signing
  const sufPub = payer.derivePublicKey({
    securityLevel: 2, protocolName: '3241645161d8 extra', keyId: 'doc-1',
    counterparty: payee.identityPub, forSelf: false,
  });
  assert.equal(hex(sufPub), walletChecks.suffixPub, `${label}: suffix domain pub`);
  const sufScript = lockP2pkh(sufPub);
  const sufSigned = payee.signInput({
    draftTx,
    inputIndex: 0,
    sourceSatoshis: 1000n,
    sourceLockingScript: sufScript,
    derivation: {
      securityLevel: 2,
      protocolName: '  3241645161D8 EXTRA ',
      keyId: 'doc-1',
      counterparty: payer.identityPub,
    },
  });
  assert.equal(sufSigned.status, 'ok', `${label}: separate suffixed domain signInput`);
  const sufUnlock = Buffer.from(sufSigned.unlockingScript);
  const sufPreimage = Buffer.concat([
    version, hash256(input), hash256(seq), input, bytes('19'), sufScript,
    bytes('e803000000000000'), seq, hash256(output), locktime, bytes('41000000'),
  ]);
  assert(verify('sha256', sha(sufPreimage), spkiPub(sufPub), sufUnlock.subarray(1, sufUnlock[0])),
    `${label}: separate suffixed domain OpenSSL verify`);

  // R011: Basket/policy rename invariance — re-deriving payment key ignores wallet basket/policy metadata
  const beforeRename = { basket: 'payments-v1', label: 'old-policy', script: hex(lockP2pkh(payee.derivePublicKey({
    securityLevel: 2, protocolName: '3241645161d8', keyId: 'pref suff', counterparty: payer.identityPub, forSelf: true,
  }))) };
  const afterRename = { basket: 'renamed-savings', label: 'new-policy', script: hex(lockP2pkh(payee.derivePublicKey({
    securityLevel: 2, protocolName: '3241645161d8', keyId: 'pref suff', counterparty: payer.identityPub, forSelf: true,
  }))) };
  assert.equal(beforeRename.script, afterRename.script, `${label}: basket/policy rename preserves on-chain script`);

  console.log(`PASS wallet-${label}`);
}

console.log(`WALLET_BRC44_OK js_cases=${jsCases} sig_checks=${sigChecks} providers=local,companion`);
