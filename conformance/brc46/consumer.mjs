import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

const [pkgIndex, vectorsPath] = process.argv.slice(2)
if (!pkgIndex || !vectorsPath) {
  console.error('usage: node conformance/brc46/consumer.mjs <pkg-index.mjs> <vectors.json>')
  process.exit(2)
}

const pkg = await import(pathToFileURL(pkgIndex).href)
const wallet = pkg.wallet
const v = JSON.parse(readFileSync(vectorsPath, 'utf8'))

const hex = (s) => Uint8Array.from(Buffer.from(s, 'hex'))
const dec = new TextDecoder('utf-8', { fatal: true })
const eqBytes = (a, b) => a && b && a.length === b.length && a.every((x, i) => x === b[i])

function req(cond, msg) {
  if (!cond) {
    console.error('FAIL', msg)
    process.exit(1)
  }
}

let count = 0
function pass(id) {
  console.log('PASS', id)
  count++
}

const atomicBeef = hex(v.atomic_beef_hex)
const inputBeef = hex(v.input_beef_hex)
const walletPriv = hex(v.wallet_priv_hex)
const anchorId = hex(v.anchor_id_hex)
const blockHeader = hex(v.block_header_hex)
const parentTxid = hex(v.parent_txid_hex)
const parentLock = hex(v.parent_lock_script_hex)
const vaultLock = hex(v.vault_lock_script_hex)
const createDraftTx = hex(v.create_draft_tx_hex)
const createUnlockSig = hex(v.create_unlock_sig_hex)
const spendDraftTx = hex(v.spend_draft_tx_hex)
const spendUnlockSig = hex(v.spend_unlock_sig_hex)

const spvReceipt = {
  mode: 'atomic', baseHeight: 1000n, anchor: { height: 1000n, id: anchorId },
  headers: [blockHeader], minimumFee: 0n, scriptWork: 4096,
}
const spvUnmined = { ...spvReceipt, mode: 'beef' }

// 1. brc46-internalize-basket-insertion-ok
const intern = wallet.internalizeAction({
  state: wallet.emptyWalletState(),
  atomicBeef,
  walletPriv,
  spv: spvReceipt,
  outputs: [{
    outputIndex: 1,
    protocol: 'basket-insertion',
    basket: 'todo tokens',
    customInstructions: '{"unlock":"ctx"}',
    tags: ['open', 'urgent'],
  }],
})
req(intern.status === 'ok' && eqBytes(intern.txid, hex(v.expected_intern_txid_hex)), `intern1 got ${intern.status}`)
req(intern.nextState.outputs.length === 1 && dec.decode(intern.nextState.outputs[0].basket) === 'todo tokens'
    && intern.nextState.outputs[0].status === 'unspent'
    && dec.decode(intern.nextState.outputs[0].customInstructions) === '{"unlock":"ctx"}', 'intern1 decoded state')
pass('brc46-internalize-basket-insertion-ok')

// 2. brc46-internalize-reject-p-prefix
const r2 = wallet.internalizeAction({
  state: wallet.emptyWalletState(), atomicBeef, walletPriv, spv: spvReceipt,
  outputs: [{ outputIndex: 1, protocol: 'basket-insertion', basket: 'p module' }],
})
req(r2.status === 'invalid-format', `r2 p-prefix got ${r2.status}`)
pass('brc46-internalize-reject-p-prefix')

// 3. brc46-internalize-reject-admin-prefix
const r3 = wallet.internalizeAction({
  state: wallet.emptyWalletState(), atomicBeef, walletPriv, spv: spvReceipt,
  outputs: [{ outputIndex: 1, protocol: 'basket-insertion', basket: 'admin secret' }],
})
req(r3.status === 'invalid-format', `r3 admin-prefix got ${r3.status}`)
pass('brc46-internalize-reject-admin-prefix')

// 4. brc46-internalize-reject-default-basket
const r4 = wallet.internalizeAction({
  state: wallet.emptyWalletState(), atomicBeef, walletPriv, spv: spvReceipt,
  outputs: [{ outputIndex: 1, protocol: 'basket-insertion', basket: 'default' }],
})
req(r4.status === 'invalid-format', `r4 default got ${r4.status}`)
pass('brc46-internalize-reject-default-basket')

// 5. brc46-internalize-reject-untrimmed-basket
const r5 = wallet.internalizeAction({
  state: wallet.emptyWalletState(), atomicBeef, walletPriv, spv: spvReceipt,
  outputs: [{ outputIndex: 1, protocol: 'basket-insertion', basket: ' todo tokens ' }],
})
req(r5.status === 'invalid-format', `r5 untrimmed got ${r5.status}`)
pass('brc46-internalize-reject-untrimmed-basket')

// 6. brc46-internalize-reject-oversized-ci
const r6 = wallet.internalizeAction({
  state: wallet.emptyWalletState(), atomicBeef, walletPriv, spv: spvReceipt,
  outputs: [{ outputIndex: 1, protocol: 'basket-insertion', basket: 'todo tokens', customInstructions: 'x'.repeat(1001) }],
})
req(r6.status === 'invalid-format', `r6 oversized ci got ${r6.status}`)
pass('brc46-internalize-reject-oversized-ci')

// 7. brc46-list-outputs-any-all-and-pagination-ok
const rows = [
  { txid: intern.txid, vout: 0, basket: 'todo tokens', tags: ['open', 'urgent'], satoshis: 500n, spendable: true, createdAt: 1000n },
  { txid: intern.txid, vout: 1, basket: 'todo tokens', tags: ['open'], satoshis: 700n, spendable: true, createdAt: 1001n },
  { txid: intern.txid, vout: 2, basket: 'todo tokens', tags: ['open', 'urgent'], satoshis: 9000n, spendable: false, createdAt: 1002n },
]
const loAll = wallet.listOutputs({ permission: 'authorized', basket: 'todo tokens', tags: ['open', 'urgent'], tagMode: 'all', limit: 10, offset: 0, rows })
req(loAll.status === 'ok' && loAll.total === 1 && loAll.satoshis === 500n && loAll.rows.length === 1, 'loAll')
const loNewest = wallet.listOutputs({ permission: 'authorized', basket: 'todo tokens', tags: ['open', 'urgent'], tagMode: 'any', limit: 1, offset: -1, rows })
req(loNewest.status === 'ok' && loNewest.total === 2 && loNewest.satoshis === 1200n && loNewest.rows.length === 1 && loNewest.rows[0].vout === 1, 'loNewest')
pass('brc46-list-outputs-any-all-and-pagination-ok')

// 8. brc46-list-outputs-balance-prefix-ok
const loBal = wallet.listOutputs({ permission: 'authorized', basket: 'balance todo tokens', limit: 10, offset: 0, rows })
req(loBal.status === 'ok' && loBal.satoshis === 1200n && loBal.rows.length === 0, 'loBal')
pass('brc46-list-outputs-balance-prefix-ok')

// 9. brc46-relinquish-output-clears-basket-preserves-unspent
const rel = wallet.relinquishOutput({ state: intern.nextStateBytes, basket: 'todo tokens', txid: intern.txid, vout: 1 })
req(rel.status === 'ok' && rel.nextState.outputs.length === 1
    && rel.nextState.outputs[0].basket === null
    && rel.nextState.outputs[0].status === 'unspent'
    && dec.decode(rel.nextState.outputs[0].customInstructions) === '{"unlock":"ctx"}', `rel got ${rel.status}`)
pass('brc46-relinquish-output-clears-basket-preserves-unspent')

// 10. brc46-relinquish-wrong-basket-and-replay-rejected
const r10a = wallet.relinquishOutput({ state: intern.nextStateBytes, basket: 'other tokens', txid: intern.txid, vout: 1 })
const r10b = wallet.relinquishOutput({ state: intern.nextStateBytes, basket: 'todo tokens', txid: intern.txid, vout: 2 })
const r10c = wallet.relinquishOutput({ state: rel.nextStateBytes, basket: 'todo tokens', txid: intern.txid, vout: 1 })
req(r10a.status === 'invalid-transition' && r10b.status === 'invalid-transition' && r10c.status === 'invalid-transition',
    `r10 got ${r10a.status}/${r10b.status}/${r10c.status}`)
pass('brc46-relinquish-wrong-basket-and-replay-rejected')

// 11. brc46-create-and-sign-basketed-output-then-spend-removes-from-basket
const initState = wallet.emptyWalletState()
initState.outputs.push({
  txid: parentTxid, vout: 0, satoshis: 5000n, lockingScript: parentLock,
  basket: new TextEncoder().encode('default'), tags: [], customInstructions: null, status: 'unspent',
})
const c1 = wallet.createAction({
  state: initState,
  reference: 'brc46-ref-create',
  draftTx: createDraftTx,
  sources: [{ txid: parentTxid, outputs: [{ satoshis: 5000n, lockingScript: parentLock }] }],
  reserved: [{ txid: parentTxid, vout: 0 }],
  newOutputs: [{ outputIndex: 0, basket: 'vault', tags: ['gold'], customInstructions: '{"tier":"vault"}' }],
  inputBeef,
  spv: spvUnmined,
})
req(c1.status === 'ok', `c1 got ${c1.status}`)
const s1 = wallet.signAction({
  state: c1.nextStateBytes,
  reference: 'brc46-ref-create',
  spends: [{ inputIndex: 0, unlockingScript: createUnlockSig }],
  spv: spvUnmined,
})
req(s1.status === 'ok' && eqBytes(s1.txid, hex(v.expected_create_txid_hex)), `s1 got ${s1.status}`)
const createdOut = s1.nextState.outputs.find(o => eqBytes(o.txid, s1.txid) && o.vout === 0)
req(createdOut && dec.decode(createdOut.basket) === 'vault' && createdOut.status === 'unspent', 'vault output tracked')

const c2 = wallet.createAction({
  state: s1.nextStateBytes,
  reference: 'brc46-ref-spend',
  draftTx: spendDraftTx,
  sources: [{ txid: s1.txid, outputs: [{ satoshis: 4500n, lockingScript: vaultLock }] }],
  reserved: [{ txid: s1.txid, vout: 0 }],
  newOutputs: [],
  spv: spvUnmined,
})
req(c2.status === 'ok', `c2 got ${c2.status}`)
const s2 = wallet.signAction({
  state: c2.nextStateBytes,
  reference: 'brc46-ref-spend',
  spends: [{ inputIndex: 0, unlockingScript: spendUnlockSig }],
  spv: spvUnmined,
})
req(s2.status === 'ok', `s2 got ${s2.status}`)
const spentOut = s2.nextState.outputs.find(o => eqBytes(o.txid, s1.txid) && o.vout === 0)
req(spentOut && spentOut.status === 'spent', 'vault output marked spent')
const loAfterSpend = wallet.listOutputs({
  permission: 'authorized', basket: 'vault', limit: 10, offset: 0,
  rows: s2.nextState.outputs.filter(o => o.basket).map(o => ({
    txid: o.txid, vout: o.vout, basket: o.basket, tags: o.tags, satoshis: o.satoshis,
    spendable: o.status === 'unspent', createdAt: 1000n,
  })),
})
req(loAfterSpend.status === 'ok' && loAfterSpend.total === 0 && loAfterSpend.rows.length === 0, 'spent vault output excluded')
pass('brc46-create-and-sign-basketed-output-then-spend-removes-from-basket')

// 12. brc46-list-outputs-permission-denied
const r12 = wallet.listOutputs({ permission: 'denied', basket: 'todo tokens', limit: 10, offset: 0, rows: [] })
req(r12.status === 'permission-denied', `r12 got ${r12.status}`)
pass('brc46-list-outputs-permission-denied')

console.log(`JS_BRC46_OK count=${count}`)
