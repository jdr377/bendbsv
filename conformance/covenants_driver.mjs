import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const [artifact, fixtures] = process.argv.slice(2)
if (!artifact || !fixtures) {
  throw new Error('usage: covenants_driver.mjs <artifact.mjs> <fixtures.jsonl>')
}
const { default: bend } = await import(pathToFileURL(resolve(artifact)).href)

function list(bytes) {
  let tail = { $: 'Nil' }
  for (let i = bytes.length - 1; i >= 0; i--) {
    tail = { $: 'Con', head: bytes[i], tail }
  }
  return tail
}

function u64(bytes) {
  return { $: 'U64', lo: bytes.readUInt32LE(0), hi: bytes.readUInt32LE(4) }
}

function outcome(capability, args) {
  if (capability === 'script') {
    const [form, locking, raw, amount] = args
    return bend.fixture_script(form[0] === 1, list(locking), list(raw), u64(amount))
  }
  const [tag, deadline, keys, locking, raw, amount, block] = args
  const template = [tag[0], tag[1], deadline.readUInt32LE(0), list(keys), list(locking)]
  if (capability === 'template') {
    return bend.fixture_template(...template)
  }
  if (capability === 'delayed') {
    const height = block.length
      ? { $: 'AuthenticatedHeight', height: u64(block) }
      : { $: 'NoAuthenticatedHeight' }
    return bend.fixture_delayed(...template, list(raw), u64(amount), height)
  }
  throw new Error(`unknown covenant fixture capability ${capability}`)
}

const seen = new Set()
const lines = readFileSync(fixtures, 'utf8').trimEnd().split('\n')
for (const line of lines) {
  const fixture = JSON.parse(line)
  const { id, capability, args, expected } = fixture
  if (typeof id !== 'string' || seen.has(id) || expected?.kind !== 'value' ||
      !Array.isArray(args) || args.some(a => typeof a !== 'string' || !/^(?:[0-9a-f]{2})*$/.test(a))) {
    throw new Error(`invalid or duplicate covenant fixture ${id}`)
  }
  seen.add(id)
  try {
    const got = outcome(capability, args.map(arg => Buffer.from(arg, 'hex')))
    if (got === expected.value) {
      console.log(`PASS ${id}`)
    } else {
      console.log(`FAIL ${id} expected ${expected.value}, got ${got}`)
      process.exitCode = 1
    }
  } catch (error) {
    console.log(`FAIL ${id} ${error.message}`)
    process.exitCode = 1
  }
}
