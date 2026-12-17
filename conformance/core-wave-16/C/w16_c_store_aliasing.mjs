#!/usr/bin/env node
// Sweep 16 lane C: challenge the 0006 single-save candidate at the store layer.
//
// The W15-A single-save suite already records crash-before-publication,
// restart-with-no-hint, original-hint redelivery and duplicate delivery with
// version/balance/outpoint/status/seen/counter observations (see A/receipts).
// This file adds what that suite does not cover:
//   * mutation by reference of a returned snapshot, separately from
//     filesystem aliasing,
//   * sibling access through symlink and hardlink names, recording inode
//     effects,
//   * a stale same-path writer (lost committed update prevented by CAS),
//   * mixed writer generations (a legacy rename caught by the CAS version),
//   * the distinction between diverging stores after rename and a lost
//     committed update.
//
// Run from the staged wallet root: node test/w16_c_store_aliasing.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { FileCasStore } from '../index.mjs';

const failures = [];
function check(id, fn, detail = '') {
  try {
    fn();
    console.log(`PASS ${id}${detail ? ' ' + detail : ''}`);
  } catch (error) {
    failures.push(id);
    console.log(`FAIL ${id} ${error.message}`);
  }
}
const bytes = (n) => Uint8Array.from([n]);
const ino = (p) => fs.statSync(p).ino;
const dev = (p) => fs.statSync(p).dev;

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'w16-c-store-'));
try {
  // --- 1. same path: a stale expected version is refused -----------------
  const p = path.join(dir, 'wallet.cas.json');
  const a = new FileCasStore(p);
  const b = new FileCasStore(p);
  const v0 = a.load().version;
  a.commitCas(v0, bytes(1));
  let conflict = null;
  try { b.commitCas(v0, bytes(2)); } catch (error) { conflict = error; }
  check('same-path-stale-write-refused', () => {
    assert.ok(conflict, 'second writer must be refused');
    assert.match(String(conflict.message), /version|conflict/i);
    assert.equal(new FileCasStore(p).load().stateBytes[0], 1,
      'the first committed update survives; no lost update');
  }, `path=${p}`);

  // --- 2. symlink name: separate lockdb path, rename replaces the link ---
  const sym = path.join(dir, 'wallet-link.cas.json');
  fs.symlinkSync(p, sym);
  const targetInoBefore = ino(sym);
  const symLstatBefore = fs.lstatSync(sym);
  const sa = new FileCasStore(p);
  const sb = new FileCasStore(sym);
  const sv = sa.load().version;
  assert.equal(sb.load().version, sv, 'both names read the same document');
  // Commit through the symlink FIRST: the rename replaces the link itself, so
  // the target keeps the old version and the second writer's CAS still holds.
  sb.commitCas(sv, bytes(4));
  sa.commitCas(sv, bytes(3));
  const symLstatAfter = fs.lstatSync(sym);
  check('symlink-name-diverges-after-rename', () => {
    assert.ok(symLstatBefore.isSymbolicLink());
    assert.ok(symLstatAfter.isFile() && !symLstatAfter.isSymbolicLink(),
      'rename replaced the symlink itself, not the target');
    assert.notEqual(symLstatAfter.ino, fs.statSync(p).ino, 'distinct inodes after rename');
    assert.equal(new FileCasStore(p).load().version, sv + 1);
    assert.equal(new FileCasStore(sym).load().version, sv + 1);
    assert.notEqual(new FileCasStore(p).load().stateBytes[0],
      new FileCasStore(sym).load().stateBytes[0],
      'both names advanced to the same version with different content: diverging stores');
  }, `targetIno=${targetInoBefore} linkIno=${symLstatAfter.ino} sameDev=${dev(p) === symLstatAfter.dev}`);

  // --- 3. hardlink name: same inode before, split by rename --------------
  const hard = path.join(dir, 'wallet-hard.cas.json');
  fs.linkSync(p, hard);
  check('hardlink-shares-inode-before', () => {
    assert.equal(ino(p), ino(hard));
  }, `ino=${ino(p)} nlink=${fs.statSync(p).nlink}`);
  const ha = new FileCasStore(p);
  const hb = new FileCasStore(hard);
  const hv = ha.load().version;
  assert.equal(hb.load().version, hv);
  ha.commitCas(hv, bytes(5));
  hb.commitCas(hv, bytes(6));
  check('hardlink-names-diverge-after-rename', () => {
    assert.notEqual(ino(p), ino(hard), 'each name now has its own inode');
    assert.equal(new FileCasStore(p).load().version, hv + 1);
    assert.equal(new FileCasStore(hard).load().version, hv + 1);
    assert.notEqual(new FileCasStore(p).load().stateBytes[0],
      new FileCasStore(hard).load().stateBytes[0]);
  }, `inoP=${ino(p)} inoHard=${ino(hard)}`);

  // --- 4. snapshot mutation by reference, separately from fs aliasing ----
  const snap = new FileCasStore(p).load();
  const committed = snap.stateBytes[0];
  snap.stateBytes[0] = 9;
  snap.metadata = { poison: true };
  const reloaded = new FileCasStore(p).load();
  check('snapshot-mutation-not-aliased', () => {
    assert.equal(reloaded.stateBytes[0], committed,
      'mutating the returned snapshot never reaches the durable document');
    assert.notDeepEqual(reloaded.metadata, { poison: true });
  });
  check('filesystem-read-sees-only-committed-bytes', () => {
    const raw = JSON.parse(fs.readFileSync(p, 'utf8'));
    assert.equal(raw.stateWst1Hex, committed.toString(16).padStart(2, '0'));
  }, 'snapshot aliasing and filesystem aliasing are different layers');

  // --- 4b. supplied state/metadata mutation after commit ----------------
  const suppliedPath = path.join(dir, 'wallet-supplied.cas.json');
  const supplied = new FileCasStore(suppliedPath);
  const argv = supplied.load().version;
  const nextState = bytes(11);
  const nextMetadata = { marker: 1 };
  supplied.commitCas(argv, nextState, [], nextMetadata);
  nextState[0] = 12;
  nextMetadata.marker = 2;
  check('supplied-state-mutation-not-aliased', () => {
    const durable = new FileCasStore(suppliedPath).load();
    assert.equal(durable.stateBytes[0], 11,
      'mutating the supplied state array after commit never reaches the document');
    assert.equal(durable.metadata.marker, 1,
      'mutating the supplied metadata object after commit never reaches the document');
  });

  // --- 5. mixed writer generations: CAS is the backstop ------------------
  const legacy = path.join(dir, 'wallet-legacy.cas.json');
  const modern = new FileCasStore(legacy);
  const ms = modern.load();
  const raw = JSON.parse(fs.readFileSync(legacy, 'utf8'));
  raw.version = ms.version + 1;
  raw.stateWst1Hex = '07';
  fs.writeFileSync(legacy + '.legacy.tmp', JSON.stringify(raw));
  fs.renameSync(legacy + '.legacy.tmp', legacy); // a pre-lockdb writer's rename
  let mixed = null;
  try { modern.commitCas(ms.version, bytes(8)); } catch (error) { mixed = error; }
  check('mixed-generation-cas-backstop', () => {
    assert.ok(mixed, 'the modern writer must not overwrite a newer generation');
    assert.equal(new FileCasStore(legacy).load().stateBytes[0], 7);
  });

  // --- 6. divergence vs lost update, stated explicitly -------------------
  check('divergence-is-not-a-lost-update', () => {
    // In cases 2 and 3 no committed update inside one name was lost: each
    // name's CAS history is intact. The names point at different stores
    // after rename, so the shared origin diverged. Case 1 is the lost-update
    // shape, and it was refused.
    assert.equal(new FileCasStore(p).load().version,
      new FileCasStore(hard).load().version);
  });
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}

if (failures.length) {
  console.log(`W16_C_FAIL ${failures.join(',')}`);
  process.exit(1);
}
console.log('W16_C_CHALLENGE_OK same-path=lost-update-prevented symlink=diverged '
  + 'hardlink=diverged snapshot=copy-isolated mixed-generation=cas-backstop');
