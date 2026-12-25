import assert from 'node:assert/strict';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const pkgDir = process.argv[2];
if (!pkgDir) throw new Error('usage: client.mjs <pkg_dir>');
const core = await import(pathToFileURL(path.join(pkgDir, 'esm/consumer.mjs')).href);

// Independent BRC-154 reference oracle (derived solely from ReferenceRepos/BRCs/wallet/0154.md)
const CIRCULAR = new Set(['brc140-sig', 'brc140-key', 'brc140-signature', 'root-sig', 'root-key', 'root-signature']);
function oracleInfo(name, authMethods) {
  if (!name || !Array.isArray(authMethods) || authMethods.length === 0) return 'invalid-format';
  if (authMethods.some((m) => !m)) return 'invalid-format';
  if (!authMethods.some((m) => !CIRCULAR.has(m))) return 'permission-denied';
  return 'ok';
}
function oracleRetrieve(status, retireAt, now) {
  if (status === 'retired') return 'permission-denied';
  if (retireAt !== null && now >= retireAt) return 'permission-denied';
  return 'ok';
}

// Published BRC-140 (3, 5) shares for deposit/enroll testing
const key = Uint8Array.from(Buffer.from('2589e5f70b70926c94ecc17ba71665e56a2c7c0255bc417867d9da384dca2977', 'hex'));
const s0 = '45s4vLL2hFvqmxrarvbRT2vZoQYGZGocsmaEksZ64o5M.A7nZrGux15nEsQGNZ1mbfnMKugNnS6SYYEQwfhfbDZG8.3.2f804d43';
const s1 = '7aPzkiGZgvU4Jira5PN9Qf9o7FEg6uwy1zcxd17NBhh3.CCt7NH1sPFgceb6phTRkfviim2WvmUycJCQd2BxauxP9.3.2f804d43';
const s2 = '9GaS2Tw5sXqqbuigdjwGPwPsQuEFqzqUXo5MAQhdK3es.8MLh2wyE3huyq6hiBXjSkJRucgyKh4jVY6ESq5jNtXRE.3.2f804d43';

let cases = 0;

// 1. /info checks (R007, R009)
for (const [id, name, methods] of [
  ['info-active-otp', 'Vault Alpha', ['email-otp']],
  ['info-mixed-auth', 'Vault Beta', ['brc140-sig', 'passkey']],
  ['info-empty-name', '', ['email-otp']],
  ['info-circular-sole', 'Circular Vault', ['brc140-sig']],
  ['info-circular-multi', 'Circular Vault 2', ['brc140-key', 'root-sig']],
  ['info-empty-item', 'Vault Gamma', ['email-otp', '']],
]) {
  const got = core.vault154CheckInfo(name, methods);
  const want = oracleInfo(name, methods);
  assert.equal(got.status, want, `${id}: got=${got.status} want=${want}`);
  cases++;
}
assert.equal(core.vault154CheckInfo('Empty Auth', []).status, 'invalid-format');
cases++;

// 2. Enroll checks (R004, R008, R012)
assert.equal(core.vault154CheckEnroll('active', s0).status, 'ok');
assert.equal(core.vault154CheckEnroll('sunset', s0).status, 'permission-denied');
assert.equal(core.vault154CheckEnroll('retired', s0).status, 'permission-denied');
assert.equal(core.vault154CheckEnroll('active', 'abandon abandon abandon about').status, 'invalid-format');
assert.equal(core.vault154CheckEnroll('active', '00'.repeat(32)).status, 'invalid-format');
cases += 5;

// 3. Retrieve checks (R008)
for (const [id, st, ret, now] of [
  ['ret-active-no-retire', 'active', null, 1770000000n],
  ['ret-sunset-before', 'sunset', 1780000000n, 1779999999n],
  ['ret-sunset-exact', 'sunset', 1780000000n, 1780000000n],
  ['ret-sunset-after', 'sunset', 1780000000n, 1780000001n],
  ['ret-retired', 'retired', null, 1770000000n],
]) {
  const got = core.vault154CheckRetrieve(st, { retireAtEpoch: ret, nowEpoch: now });
  const want = oracleRetrieve(st, ret, now);
  assert.equal(got.status, want, `${id}: got=${got.status} want=${want}`);
  cases++;
}

// 4. Deposit plan checks (R002, R003, R012)
assert.equal(core.vault154CheckDepositPlan([], []).status, 'ok');
assert.equal(core.vault154CheckDepositPlan(['https://v1.example', 'https://v2.example', 'https://v3.example'], [s0, s1, s2]).status, 'ok');
assert.equal(core.vault154CheckDepositPlan(['https://v1.example', 'https://v2.example', 'https://v3.example'], [s0, s1]).status, 'ok');
assert.equal(core.vault154CheckDepositPlan(['https://v1.example', 'https://v1.example'], [s0, s1]).status, 'permission-denied');
assert.equal(core.vault154CheckDepositPlan(['https://v1.example', 'https://v2.example'], [s0, s1, s2]).status, 'permission-denied');
assert.equal(core.vault154CheckDepositPlan(['https://v1.example'], ['raw-master-key-not-brc140']).status, 'invalid-format');
cases += 6;

// Verify reconstructed shares still recover exact original key
const rec = core.reconstructRecoveryShares([s0, s1, s2]);
assert.equal(rec.status, 'ok');
assert.deepEqual(rec.key, key);
cases++;

console.log(`JS_BRC154_OK cases=${cases}`);
