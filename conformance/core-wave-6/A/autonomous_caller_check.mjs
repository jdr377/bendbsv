// Wave-6 Track A06: import the compiled autonomous_caller.bend artifact
// and compare its pure main() result with the frozen expectation recorded
// in cases.json (derived from pinned BRC-181 SS5/SS6/SS9 text).
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:path'
import { resolve } from 'node:path'
import assert from 'node:assert/strict'

const artifact = process.argv[2]
assert.ok(artifact, 'usage: node autonomous_caller_check.mjs <artifact>')
const lib = (await import(pathToFileURL(resolve(artifact)).href)).default
const cases = JSON.parse(readFileSync(new URL('./cases.json', import.meta.url), 'utf8'))
const got = lib.main()
assert.equal(got, cases.autonomous_caller_expected, `autonomous caller mismatch:\n got=${got}\nwant=${cases.autonomous_caller_expected}`)
console.log(`PASS a06-autonomous-caller ${got}`)
