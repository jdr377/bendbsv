import assert from 'node:assert/strict'
import { createHash, createPublicKey, verify } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

const { wallet } = await import(pathToFileURL(process.argv[2]))
const rows = JSON.parse(readFileSync(process.argv[3]))
const v = JSON.parse(readFileSync(process.argv[4]))
const hex = text => Buffer.from(text, 'hex')
const sha = bytes => createHash('sha256').update(bytes).digest()
const hash256 = bytes => sha(sha(bytes))
const cat = (...xs) => Buffer.concat(xs)
const id = hex(v.asset).reverse()
const source = hex(v.tx).subarray(-34, -4)
const statuses = { ok: 0, unsupported: 7, 'invalid-format': 29, 'permission-denied': 37, 'missing-dependency': 16 }

// Independent A.14 check. The wallet chooses nonces. Verify all positions,
// conservation and the full ForkID preimage with Node/OpenSSL.
function verifyTransfer(tx) {
  const header = hex('0100000001')
  const prev = cat(id, Buffer.alloc(4))
  assert.deepEqual(tx.subarray(0,41), cat(header,prev))
  const unlock = tx.subarray(42, 42 + tx[41])
  const sig = unlock.subarray(1,unlock[0])
  assert.equal(unlock[unlock[0]], 65)
  assert.deepEqual(unlock.subarray(1 + unlock[0]), cat(Buffer.of(33),hex(v.pub)))
  const tail = tx.subarray(42 + unlock.length)
  assert.deepEqual(tail.subarray(0,5),hex('ffffffff03'))
  assert.deepEqual(tail.subarray(-4),Buffer.alloc(4))
  const outputs = tail.subarray(5,-4)
  const one = hex('01000000000000003e')
  const first = cat(one,hex(v.payment))
  assert.deepEqual(outputs.subarray(0,first.length),first)
  const change = outputs.subarray(first.length)
  assert.deepEqual(change,cat(one,Buffer.of(32),id,hex('02bc026d76a914'),
    hex('2f9336fdfe7c9db6f9d94e7a81232b41ed51662e88ac'),
    hex('dc030000000000001976a91496f7c6aff5874d2c57f8ca75466d3620fffb9bc488ac')))
  const pub = createPublicKey({ format:'der', type:'spki', key:cat(hex('3036301006072a8648ce3d020106052b8104000a032200'),hex(v.pub)) })
  const preimage = cat(header.subarray(0,4),hash256(prev),hash256(hex('ffffffff')),prev,
    Buffer.of(source.length),source,hex('e803000000000000ffffffff'),hash256(outputs),hex('0000000041000000'))
  assert.ok(verify('sha256',sha(preimage),pub,sig))
}

for (const row of rows) {
  const result = wallet.color207(row.fields.map(hex))
  assert.equal(result.status,row.status,row.id + ' got ' + result.status)
  const out = result.bytes && Buffer.from(result.bytes)
  if (row.id === 'color-A01') assert.deepEqual(out,Buffer.of(4))
  if (row.id === 'color-A04') assert.deepEqual(out,hex(v.pub))
  if (row.id === 'color-A05') assert.deepEqual(out,hex(v.peerPub))
  if (row.id === 'color-A09') assert.deepEqual(out,cat(id,hex('e803000000000000e803000000000000'),source))
  if (row.id === 'color-A14') verifyTransfer(out)
  if (row.status !== 'ok') assert.equal(out,undefined)
  console.log([row.id,statuses[row.status],...(out ? [out.toString('hex')] : [])].join(' '))
}
