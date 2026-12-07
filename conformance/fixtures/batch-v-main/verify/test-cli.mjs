#!/usr/bin/env node
// test-cli.mjs -- retained acceptance test driver for the offline verify CLI
// (bsv-plan-verify-interface).
//
// Launches the PUBLIC command (cli/verify.mjs) as a subprocess per case.
// Protocol cases: feed one NDJSON request on stdin; compare stdout JSON,
// stderr and exit code against the pinned fixture expectation.
// Driver-level cases: malformed JSON on stdin and a missing request file.
// Calling an internal validator directly is NOT what this exercises.
//
// Usage:
//   node test-cli.mjs [--core <artifact.mjs>] [--fixtures <fixtures.jsonl>]
// Defaults: the build harness output .scratch/verify-cli-build/esm/verify_core.mjs
// and the fixtures.jsonl next to this script.
// Exit codes: 0 = all cases pass; 1 = at least one failure; 2 = usage error.

import { spawnSync } from 'node:child_process';
import { readFileSync, existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(HERE, '..', '..', '..', '..');
const CLI = join(REPO, 'cli', 'verify.mjs');

function parseArgs(argv) {
  const out = { core: undefined, fixtures: join(HERE, 'fixtures.jsonl') };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--core') { out.core = argv[++i]; continue; }
    if (a.startsWith('--core=')) { out.core = a.slice('--core='.length); continue; }
    if (a === '--fixtures') { out.fixtures = argv[++i]; continue; }
    if (a.startsWith('--fixtures=')) { out.fixtures = a.slice('--fixtures='.length); continue; }
    if (a === '--help') { out.help = true; continue; }
    return { error: 'unknown flag: ' + a };
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));
if (args.help) { process.stderr.write('usage: node test-cli.mjs [--core <artifact.mjs>] [--fixtures <fixtures.jsonl>]\n'); process.exit(0); }
if (args.error) { process.stderr.write('error: ' + args.error + '\n'); process.exit(2); }

const CORE = args.core ?? join(REPO, '.scratch', 'verify-cli-build', 'esm', 'verify_core.mjs');
if (!existsSync(CORE)) {
  process.stderr.write(`error: core artifact not found: ${CORE} (build it first or pass --core)\n`);
  process.exit(2);
}
if (!existsSync(CLI)) { process.stderr.write(`error: CLI not found: ${CLI}\n`); process.exit(2); }
if (!existsSync(args.fixtures)) { process.stderr.write(`error: fixtures not found: ${args.fixtures}\n`); process.exit(2); }

const fixtures = [];
for (const [n, line] of readFileSync(args.fixtures, 'utf8').split(/\r?\n/).entries()) {
  if (!line.trim()) continue;
  try {
    fixtures.push(JSON.parse(line));
  } catch (e) {
    process.stderr.write(`error: fixtures line ${n + 1} is not valid JSON\n`);
    process.exit(2);
  }
}
const ids = fixtures.map((f) => f.id);
const dupes = ids.filter((v, i) => ids.indexOf(v) !== i);
if (dupes.length) { process.stderr.write(`error: duplicate fixture ids: ${[...new Set(dupes)].join(',')}\n`); process.exit(2); }

let failures = 0;
const reported = new Set();
function verdict(id, ok, reason) {
  reported.add(id);
  if (ok) process.stdout.write(`PASS ${id}\n`);
  else { failures++; process.stdout.write(`FAIL ${id} ${reason}\n`); }
}
function runCli(feed, extraArgs, cwd) {
  return spawnSync(process.execPath, [CLI, '--core', CORE, ...extraArgs], {
    input: feed,
    cwd: cwd ?? REPO,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    timeout: 120000,
  });
}
function runProtocol(c) {
  const line = JSON.stringify(c.request);
  const r = runCli(line + '\n', ['--stdin']);
  const stderr = (r.stderr ?? '').trim();
  if (r.error) return { ok: false, reason: `spawn error: ${r.error.message}` };
  if (r.status !== 0) return { ok: false, reason: `exit ${r.status}; stderr: ${stderr.slice(0, 200)}` };
  const outLines = (r.stdout ?? '').trim().split(/\r?\n/).filter(Boolean);
  if (outLines.length !== 1) return { ok: false, reason: `expected exactly one result line, got ${outLines.length}` };
  let got;
  try { got = JSON.parse(outLines[0]); } catch { return { ok: false, reason: 'stdout result is not valid JSON' }; }
  if (got.id !== c.request.id) return { ok: false, reason: `id mismatch: ${got.id} != ${c.request.id}` };
  const exp = c.expected;
  for (const k of ['outcome', 'scope', 'detail']) {
    if (Object.prototype.hasOwnProperty.call(exp, k) && got[k] !== exp[k]) {
      return { ok: false, reason: `${k}: got "${got[k]}", expected "${exp[k]}"` };
    }
  }
  if (stderr !== '') return { ok: false, reason: `unexpected stderr: ${stderr.slice(0, 200)}` };
  return { ok: true };
}
function runDriverCase(c) {
  if (c.id === 'malformed-request-json') {
    const r = runCli('this is not json\n', ['--stdin']);
    if (r.error) return { ok: false, reason: `spawn error: ${r.error.message}` };
    const stderr = (r.stderr ?? '').trim();
    const outLines = (r.stdout ?? '').trim().split(/\r?\n/).filter(Boolean);
    if (r.status === 0) return { ok: false, reason: 'expected nonzero exit for malformed input' };
    if (stderr === '') return { ok: false, reason: 'expected stderr diagnostics for malformed input' };
    if (outLines.length !== 1) return { ok: false, reason: `expected one error result line, got ${outLines.length}` };
    let got;
    try { got = JSON.parse(outLines[0]); } catch { return { ok: false, reason: 'error result is not valid JSON' }; }
    if (got.outcome !== 'error') return { ok: false, reason: `expected outcome "error", got "${got.outcome}"` };
    return { ok: true };
  }
  if (c.id === 'missing-request-file') {
    const missing = join(HERE, 'nonexistent-fixture-file-that-does-not-exist.json');
    const r = runCli(undefined, [missing]);
    if (r.error) return { ok: false, reason: `spawn error: ${r.error.message}` };
    const stderr = (r.stderr ?? '').trim();
    if (r.status === 0) return { ok: false, reason: 'expected nonzero exit for a missing request file' };
    if (stderr === '') return { ok: false, reason: 'expected stderr diagnostics for a missing request file' };
    return { ok: true };
  }
  return { ok: false, reason: `unknown driver case: ${c.id}` };
}

for (const c of fixtures) {
  if (c.request) {
    const r = runProtocol(c);
    verdict(c.id, r.ok, r.reason ?? '');
  } else {
    const r = runDriverCase(c);
    verdict(c.id, r.ok, r.reason ?? '');
  }
}

const missing = ids.filter((id) => !reported.has(id));
if (missing.length) {
  process.stderr.write(`error: fixture ids not exercised: ${missing.join(',')}\n`);
  process.exit(2);
}
if (failures > 0) { process.stdout.write('RESULT fail\n'); process.exit(1); }
process.stdout.write('RESULT ok\n');
process.exit(0);
